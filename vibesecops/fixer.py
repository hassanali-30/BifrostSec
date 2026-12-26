"""Conservative, opt-in source edits for a small set of unambiguous findings."""
import re
from pathlib import Path


SAFE_REPLACEMENTS = {
    "TLS_VERIFICATION_DISABLED": (
        (".py", re.compile(r"(\bverify\s*=\s*)False\b"), r"\1True"),
        (".js", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b"), r"\1true"),
        (".ts", re.compile(r"(\brejectUnauthorized\s*:\s*)false\b"), r"\1true"),
    ),
    "DEBUG_SERVER_REVIEW": (
        (".py", re.compile(r"(\bdebug\s*=\s*)True\b"), r"\1False"),
    ),
}
SUPPORTED = {".py", ".js", ".jsx", ".ts", ".tsx", ".html", ".json", ".yaml", ".yml", ".toml", ".ini", ".env", ".cfg"}
EXCLUDED = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}


def apply_safe_fixes(root, findings):
    """Apply exact, single-line replacements at locations reported by the scanner.

    Returns redacted change metadata. The caller should operate on a disposable copy.
    """
    root = Path(root)
    changes = []
    targets = {}
    for finding in findings:
        rule = finding.get("rule")
        line = finding.get("line", 0)
        if rule not in SAFE_REPLACEMENTS or not isinstance(line, int) or line < 1:
            continue
        location = Path(finding.get("location", ""))
        if not str(location):
            continue
        # Scanner reports paths relative to the scanned root, while callers may
        # also provide absolute paths. Normalize both and reject escapes.
        resolved_root = root.resolve()
        candidate = location if location.is_absolute() else resolved_root / location
        try:
            relative = candidate.resolve().relative_to(resolved_root)
        except (ValueError, OSError):
            continue
        patterns = [(pattern, replacement) for extension, pattern, replacement in SAFE_REPLACEMENTS[rule]
                    if relative.suffix.lower() == extension]
        if patterns:
            targets.setdefault((relative, line), []).extend((rule, pattern, replacement) for pattern, replacement in patterns)
    if not targets:
        return changes
    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in EXCLUDED for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() not in SUPPORTED or path.stat().st_size > 1024 * 1024:
            continue
        try:
            original = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        lines = original.splitlines(keepends=True)
        updated_lines = list(lines)
        for (relative, number), patterns in targets.items():
            if relative != path.relative_to(root) or number > len(lines):
                continue
            updated = lines[number - 1]
            for rule, pattern, replacement in patterns:
                updated, count = pattern.subn(replacement, updated)
                if count:
                    changes.append({"file": relative.as_posix(), "line": number, "rule": rule,
                                    "replacements": count, "change": "Applied a conservative configuration correction."})
            updated_lines[number - 1] = updated
        updated = "".join(updated_lines)
        if updated != original:
            path.write_text(updated, encoding="utf-8")
    return changes
