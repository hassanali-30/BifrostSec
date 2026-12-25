# 27-point web application security checklist

The control names and order below are based on the 27-point checklist provided by the project owner. VibeSecOps tracks every control. Automated findings are review signals, not proof of a vulnerability; absence of a finding never means a control passed.

| # | Control | What to verify | VibeSecOps evidence |
|---:|---|---|---|
| 1 | Login that's secure | Secure authentication, credential handling and session lifecycle. | Manual review |
| 2 | API keys out | No API keys in frontend code or public repositories. | Hard-coded secret / client-exposed variable signals |
| 3 | Database locked | Authentication, network restrictions and least-privilege database permissions. | Embedded connection credential signal; review permissions manually |
| 4 | HTTPS only | HTTPS enforcement, trusted TLS certificates and secure deployment. | Disabled verification / HSTS signals; review production TLS manually |
| 5 | Passwords hashed | Argon2id or bcrypt with suitable salts and cost parameters. | Fast general-purpose password hash signal |
| 6 | Forms checked server-side | Validate user input, type, length and permission on the server. | Dynamic SQL construction signal; test actual form validation manually |
| 7 | Scripts blocked | Output encoding, sanitization and appropriate CSP. | Dynamic execution, raw HTML sinks and CSP observations |
| 8 | Weird logins logged | Record unusual authentication attempts and suspicious activity without logging credentials. | Manual logging/alert verification |
| 9 | Admin locked | Strict role and object-level authorization on admin routes. | Manual authorization integration tests |
| 10 | Login limit | Rate limiting and appropriate lockout behavior. | Manual controlled staging verification |
| 11 | Only my domain | Explicit trusted origins and host configuration. | Wildcard CORS / unrestricted cross-origin settings |
| 12 | Security headers | CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options and referrer policy. | Local header review |
| 13 | Cookie protected | Secure, HttpOnly and appropriate SameSite for session cookies. | Local cookie attribute review and browser token storage signals |
| 14 | Forged requests blocked | CSRF protection using appropriate tokens and/or origin validation. | Explicit disabled/exempted CSRF configuration signal; verify state changes manually |
| 15 | Reset links expire | Short-lived, single-use reset tokens; invalidate after use. | Manual lifecycle tests |
| 16 | Uploads limited | Restrict file size, type, content handling and permissions. | Manual tests with benign fixtures |
| 17 | Price from the server | Calculate price, discounts and transaction totals on the backend. | Manual business-logic tests using synthetic transactions |
| 18 | Webhooks signed | Verify signatures over the raw request body and replay safeguards. | Manual signature validation tests with synthetic events |
| 19 | Debug off | Disable debug mode and detailed error messages in production. | Source/debug configuration signals |
| 20 | Env variables checked | Protected environment variables and secret-manager configuration. | Secret and public-variable signals |
| 21 | Dependencies updated | Review advisories, update vulnerable libraries and verify lockfile integrity. | External dependency review required |
| 22 | Unused packages out | Remove unused dependencies and rerun regression tests. | External inventory and code-usage review |
| 23 | Exposed files gone | Remove sensitive configuration, backups and data from deployed public roots. | Potential sensitive file under conventional public asset directory |
| 24 | Git history scanned | Check relevant refs and historical commits for accidentally committed secrets. | Optional bounded local history review; use a dedicated scanner for full coverage |
| 25 | Leaked key rotated | Revoke exposed credentials, replace keys and review affected deployments. | Secret signals trigger follow-up; revocation is manually verified |
| 26 | Full review | Verify the security controls, record evidence, check coverage and resolve findings. | Checklist completeness and coverage gates |
| 27 | Try to break | Authorized penetration testing within a controlled and documented scope. | Manual authorized assessment; VibeSecOps is not an exploitation tool |

## Tooling and implementation references

These are the recommended implementation choices provided with the checklist, not tools automatically invoked by VibeSecOps.

| Security area | Recommended implementation |
|---|---|
| Password security | Argon2id / bcrypt |
| API key protection | Secrets Manager / environment variables |
| Web application security | OWASP Top 10 |
| Network encryption | TLS 1.2 / TLS 1.3 |
| XSS protection | CSP / output encoding |
| CSRF protection | CSRF tokens |
| Brute-force protection | Rate limiting |
| Security monitoring | SIEM / Wazuh |
| Vulnerability scanning | OWASP ZAP / Burp Suite |
| Dependency scanning | Dependabot / Snyk; SupplyGuard for offline dependency policy |
| Secret scanning | Gitleaks / TruffleHog |
| Penetration testing | Nmap / Burp Suite (only within an explicitly authorized scope) |

## Running the 27-point checklist

```bash
python -m vibesecops checklist /path/to/app --output checklist.report.json
python -m vibesecops checklist /path/to/git-repo --history --max-commits 25
python -m vibesecops checklist /path/to/app --url http://127.0.0.1:8766/secure
```

- `attention_required`: one or more automated review signals apply to the control.
- `not_verified`: no reviewer evidence was supplied and no mapped signal was found.
- `manual_pass`: reviewer supplied a passing attestation; the tool did not independently validate it.
- `manual_fail`: reviewer supplied a failing attestation.
- `not_applicable`: reviewer documented that the control does not apply. A scanner finding still overrides an N/A or pass attestation.

### Evidence and release gates

Provide a compact, redacted JSON object keyed by control ID. For each reviewed control, supply `status` (`passed`, `failed`, or `not_applicable`) and a reference to the actual supporting test, ticket or review artifact. Do not include raw credentials or logs. The example below is illustrative, not a test result:

```json
{
  "12": {"status": "passed", "reference": "HEADER-TEST-01"},
  "18": {"status": "failed", "reference": "WEBHOOK-ISSUE-01"}
}
```

```bash
python -m vibesecops checklist /path/to/app --evidence evidence.json --require-complete
```

A manual failure always yields exit code 1; `--require-complete` also fails for unverified or attention-required controls. The normal scanner severity threshold applies independently. Scan reports retain findings and distinguish user-supplied evidence from automated observations.

The source video's illustrative result (three findings, two fixed, one open for a payment webhook) is not a result of VibeSecOps. In a real project, verify webhook signatures and record the actual test evidence before marking control 18 as passed.

## History review limitations

The optional history command reads recent non-merge commits reachable from local HEAD (default 25, maximum 100), examines added text lines with redacted secret heuristics, and caps patch review at 4 MiB. It does not inspect all refs, binary objects or removed/rewritten histories, validate whether a credential is live, remove secrets, or rotate credentials. Use Gitleaks, TruffleHog or another approved comprehensive scanner for broader coverage; perform rotation through the relevant secret provider.
