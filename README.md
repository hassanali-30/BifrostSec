# VibeSecOps

**QA and security review for AI-generated applications and websites.**

VibeSecOps helps developers inspect AI-generated source and configuration before deployment. It combines an offline source scanner with a bounded local web-header review. The GUI can also make a disposable copy of selected files, apply a small set of exact safe corrections, and scan the copy again. Reports contain rule IDs, severity, source locations and remediation guidance without reproducing detected credential values.

## QA and safe fixes

In the GUI, choose the project folder or files and select **Scan source** to review them. Select **Create fixed copy** to get a ZIP with the selected files, a before-and-after scan report, and any safe corrections. The original files are not changed. The current auto-fix set is deliberately narrow: Python `debug=True` and disabled TLS verification, plus JavaScript/TypeScript `rejectUnauthorized: false`. Findings outside these exact patterns stay open for manual review. Review the downloaded diff and report before using the copy.

## Security review workflow

The evidence-driven review workflow combines scanner signals, optional local Git history and reviewer attestations. It never marks an untested control as passed. See the [security review guide](docs/security-checklist.md) for usage details.

```bash
python -m vibesecops checklist examples/sample_app
python -m vibesecops checklist /path/to/git-repo --history --max-commits 25 --output checklist.report.json
python -m vibesecops checklist /path/to/app --evidence evidence.json --require-complete
```

## What it checks

| Area | Coverage |
|---|---|
| Secrets | Potential hard-coded credentials, private-key markers, sensitive client-exposed variables |
| Python | AST-based checks for dynamic execution, shell execution, dynamic SQL text, disabled TLS verification, debug mode and deserialization |
| JavaScript / TypeScript | Dynamic-code patterns, raw HTML rendering, browser token storage, wildcard CORS and TLS config |
| Configuration | Supported environment/configuration formats; debug and unrestricted cross-origin settings |
| Local websites | CSP, framing restrictions, nosniff, referrer policy, HTTPS HSTS, CORS and cookie attributes |
| Git history | Optional redacted review of added text lines in recent local commits |
| Review workflow | Evidence references and release completion gate |
| CI | Severity thresholds, JSON reports and SARIF 2.1.0 output |

Findings are heuristic review signals and configuration observations. They do not establish exploitability or certify an application as secure.

## Architecture

```mermaid
flowchart LR
    S[Source tree] --> I[Bounded file inventory]
    I --> A[Python AST]
    I --> R[Pattern rules]
    W[Explicit loopback URL] --> H[One read-only HTTP request]
    H --> K[Header and cookie review]
    A --> D[Redacted findings]
    R --> D
    K --> D
    D --> J[JSON or SARIF]
    D --> G[CI severity gate]
```

## Quick start

Python 3.10 or newer; no external runtime dependencies.

### Browser GUI

Install and launch the local dashboard from the project folder:

```bash
py -m pip install -e .
py -m vibesecops.gui
```

It opens at `http://127.0.0.1:8765` and provides source, loopback website-header, and application checklist reviews. For source and checklist scans, you can enter a local folder path or choose files/a folder in the browser. Only the selected files are sent to the loopback app; it does not get unrestricted access to your computer. Uploads are limited to 5,000 files, 1 MiB per file, and 25 MiB total, then removed after the scan. The server binds to loopback only. Stop it with `Ctrl+C`.

```bash
git clone https://github.com/hassanali-30/VibeSecOps.git
cd VibeSecOps
py -m pip install -e .
py -m vibesecops.gui
```

For command-line use:

```bash
python -m vibesecops --help
python -m vibesecops source examples/sample_app
```

To audit your own project:

```bash
python -m vibesecops source /path/to/your/app --fail-on medium --output findings.report.json
python -m vibesecops source /path/to/your/app --format sarif --output findings.sarif
```

The output path must not already exist. This avoids accidental source-file overwrite. The source mode reads supported files only and does not execute, install or import application code.

### Local website review

Start the synthetic header fixture in a terminal:

```bash
python examples/demo_web.py
```

In another terminal:

```bash
python -m vibesecops web http://127.0.0.1:8766/secure
python -m vibesecops web http://127.0.0.1:8766/insecure --fail-on medium
```

The first fixture has a restrictive sample header configuration. The second intentionally omits controls so the scanner can demonstrate its findings. The runner does not follow redirects, submit forms, crawl paths, collect response bodies, send credentials or make requests to remote websites. Use it on applications you own or have authorization to test.

## CI behavior

| Exit code | Meaning |
|---|---|
| 0 | Findings below the configured threshold |
| 1 | One or more findings at or above the threshold |
| 2 | Input or operational error |

Default gating is `--fail-on high`. Checklist mode can also enforce `--require-complete`; manual failures fail independently of the severity threshold. Use `--fail-on medium` for stronger review or `--fail-on none` for reporting alone. The source report includes coverage counters and flags empty/incomplete eligible-file scans. Dependency, build and cache trees are intentionally excluded.

### Tests

```bash
python -m unittest discover -s tests -v
python -m compileall -q vibesecops tests examples
```

GitHub Actions runs the test suite and sample source scan on Python 3.10, 3.12 and 3.13.

## Limitations and review checklist

- Checklist controls without scanner evidence remain unverified unless a reviewer supplies a redacted attestation. The tool does not independently validate manual evidence.
- Git history checks are opt-in, local-only and bounded to recent non-merge commits. They are not an exhaustive history scan or key-rotation service.
- Safe fixes only cover the exact patterns documented above. They do not repair business logic, authentication, authorization, secrets, dependencies or framework-specific behavior.

- Static source checks cover UTF-8 Python, JavaScript, TypeScript, Vue, Svelte, Astro, HTML, several common backend languages and selected text configuration formats. Framework-specific dataflow, aliases, multiline patterns, encrypted files, generated assets and unrecognized languages can be missed.
- The source inventory deliberately skips dependency/build/cache folders, symlinks, binary or non-UTF-8 files and files over 1 MiB; at most 5,000 eligible files are considered.
- Secret detection is best-effort and can miss unusual names or formats. It redacts matched credential values, but reports may still contain sensitive file paths. Treat reports as private.
- Header findings refer to a single response; they do not prove cross-site scripting, clickjacking, injection or broken access control vulnerabilities. Local HTTP does not test production TLS or deployment settings.
- This is not a full DAST, SAST or vulnerability-certification product. Verify business logic, authentication, object-level access control, dependency vulnerabilities, storage security and production infrastructure separately.
- SARIF output is structured for CI integration; external SARIF schema validation and GitHub code-scanning upload were not performed in the local test environment.
