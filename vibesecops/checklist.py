"""The 27-point application security checklist and evidence assessment."""
from dataclasses import dataclass
import re

from .report import ordered


@dataclass(frozen=True)
class Control:
    id: int
    title: str
    verification: str
    automation: tuple[str, ...] = ()


CONTROLS = (
    Control(1, "Login that's secure", "Verify authentication, session lifecycle, and MFA or equivalent controls against the application threat model."),
    Control(2, "API keys out", "Confirm keys remain server-side, inspect bundle and repository exposure, and manage keys in a secret store.",
            ("HARDCODED_SECRET_REVIEW", "PRIVATE_KEY_MATERIAL", "PUBLIC_SECRET_VARIABLE")),
    Control(3, "Database locked", "Review database authentication, network reachability, least-privilege roles and row-level access.", ("DATABASE_CREDENTIAL_REVIEW",)),
    Control(4, "HTTPS only", "Verify deployment redirects, certificate trust and TLS 1.2/1.3 configuration.", ("TLS_VERIFICATION_DISABLED", "HSTS_MISSING", "HSTS_INVALID_REVIEW")),
    Control(5, "Passwords hashed", "Verify stored credentials use Argon2id or bcrypt with appropriate salts and cost parameters.", ("PASSWORD_HASH_REVIEW",)),
    Control(6, "Forms checked server-side", "Test server-side schema, length, type and authorization validation with synthetic valid and invalid input.", ("SQL_CONSTRUCTION_REVIEW",)),
    Control(7, "Scripts blocked", "Review output encoding, escaping, sanitizer usage and CSP.", ("DOM_HTML_SINK", "DYNAMIC_CODE_EXECUTION", "CSP_MISSING", "CSP_UNSAFE_EVAL")),
    Control(8, "Weird logins logged", "Verify authentication event logging, unusual activity alerts and redaction of credentials."),
    Control(9, "Admin locked", "Use authorized test accounts to verify administrative role enforcement and object-level authorization."),
    Control(10, "Login limit", "Confirm login and reset throttling and lockout behavior in a controlled staging environment."),
    Control(11, "Only my domain", "Review explicit allowed origins, trusted host configuration and credentialed CORS behavior.", ("WILDCARD_CORS_REVIEW", "CORS_CREDENTIAL_CONFIG", "INSECURE_CONFIG_REVIEW")),
    Control(12, "Security headers", "Review CSP, HSTS, framing restrictions, nosniff and an appropriate referrer policy.", ("CSP_MISSING", "CSP_UNSAFE_EVAL", "FRAME_PROTECTION_REVIEW", "NOSNIFF_MISSING", "REFERRER_POLICY_MISSING", "HSTS_MISSING", "HSTS_INVALID_REVIEW")),
    Control(13, "Cookie protected", "Verify session cookies use HttpOnly, Secure and appropriate SameSite attributes.", ("COOKIE_HTTPONLY_REVIEW", "COOKIE_SECURE_REVIEW", "COOKIE_SAMESITE_REVIEW", "BROWSER_CREDENTIAL_STORAGE")),
    Control(14, "Forged requests blocked", "Verify CSRF protection or suitable origin validation on state-changing authenticated requests.", ("CSRF_DISABLED_REVIEW",)),
    Control(15, "Reset links expire", "Test short-lived, single-use password reset tokens and invalidation after use."),
    Control(16, "Uploads limited", "Verify file size, type and permission limits; validate server-side content handling using benign test fixtures."),
    Control(17, "Price from the server", "Confirm all prices, discounts, totals and currency values are calculated and validated server-side in test transactions."),
    Control(18, "Webhooks signed", "Verify signatures against the raw request body, reject missing or invalid signatures and check replay protection using synthetic events."),
    Control(19, "Debug off", "Verify production debug and detailed exception output are disabled.", ("DEBUG_SERVER_REVIEW", "INSECURE_CONFIG_REVIEW")),
    Control(20, "Env variables checked", "Review deployment environment configuration, secret management, frontend prefixes and required-variable validation.", ("HARDCODED_SECRET_REVIEW", "DATABASE_CREDENTIAL_REVIEW", "PUBLIC_SECRET_VARIABLE")),
    Control(21, "Dependencies updated", "Review current dependency advisories, lockfile integrity and patch status with a dependency scanner."),
    Control(22, "Unused packages out", "Review dependency inventory and application usage; remove unnecessary packages with regression tests."),
    Control(23, "Exposed files gone", "Review deployed static roots, backups and configuration file exposure.", ("PUBLIC_SENSITIVE_FILE_REVIEW",)),
    Control(24, "Git history scanned", "Review all required Git refs with an approved secret scanner; investigate potential secrets and record coverage.", ("HISTORY_SECRET_REVIEW", "HISTORY_SCAN_LIMIT")),
    Control(25, "Leaked key rotated", "Confirm real exposed credentials were revoked or rotated; review affected deployments and logs.", ("HISTORY_SECRET_REVIEW", "HARDCODED_SECRET_REVIEW", "PRIVATE_KEY_MATERIAL", "DATABASE_CREDENTIAL_REVIEW")),
    Control(26, "Full review", "Review scanner coverage, business logic, threat model, manual evidence and unresolved issues before release.", ("SOURCE_READ_INCOMPLETE", "NO_SUPPORTED_FILES", "SCAN_LIMIT", "PYTHON_PARSE_INCOMPLETE", "HISTORY_SCAN_LIMIT", "SHELL_EXECUTION_REVIEW", "UNSAFE_DESERIALIZATION_REVIEW")),
    Control(27, "Try to break", "Perform authorized security testing in a staging environment, using benign fixtures, explicit scope and documented remediation."),
)
REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/ -]{0,119}$")
EVIDENCE_STATUSES = {"passed", "failed", "not_applicable"}


def validate_evidence(document):
    """Accept compact reviewer attestations, not raw logs or credential values."""
    if not isinstance(document, dict):
        raise ValueError("Checklist evidence must be a JSON object keyed by control ID")
    evidence = {}
    for key, value in document.items():
        if not isinstance(key, str) or not key.isdigit() or not 1 <= int(key) <= 27 or str(int(key)) != key:
            raise ValueError("Evidence control IDs must be strings from 1 to 27")
        if not isinstance(value, dict) or set(value) != {"status", "reference"}:
            raise ValueError(f"Control {key}: provide status and reference only")
        status, reference = value["status"], value["reference"]
        if not isinstance(status, str) or status not in EVIDENCE_STATUSES:
            raise ValueError(f"Control {key}: status must be passed, failed or not_applicable")
        if not isinstance(reference, str) or not REFERENCE.fullmatch(reference) or "://" in reference:
            raise ValueError(f"Control {key}: provide a short redacted evidence reference, not a URL or raw log")
        evidence[int(key)] = {"status": status, "reference": reference}
    return evidence


def checklist_report(findings, coverage, evidence=None):
    evidence = evidence or {}
    all_findings = ordered(findings)
    rows = []
    for control in CONTROLS:
        relevant = [f for f in all_findings if f.rule in control.automation]
        attestation = evidence.get(control.id)
        if attestation and attestation["status"] == "failed":
            status = "manual_fail"
        elif relevant:
            status = "attention_required"
        elif attestation:
            status = "manual_pass" if attestation["status"] == "passed" else "not_applicable"
        else:
            status = "not_verified"
        rows.append({"id": control.id, "title": control.title, "status": status,
                     "verification": control.verification, "automated_signals": list(control.automation),
                     "findings": [{"rule": f.rule, "severity": f.severity, "location": f.location,
                                   "line": f.line, "message": f.message, "recommendation": f.recommendation} for f in relevant],
                     "reviewer_evidence": attestation})
    statuses = ("manual_pass", "manual_fail", "not_applicable", "attention_required", "not_verified")
    mapped_rules = {rule for control in CONTROLS for rule in control.automation}
    return {"kind": "27_point_security_checklist", "coverage": coverage,
            "summary": {status: sum(row["status"] == status for row in rows) for status in statuses},
            "controls": rows,
            "unmapped_findings": [{"rule": f.rule, "severity": f.severity, "location": f.location,
                                   "line": f.line, "message": f.message, "recommendation": f.recommendation}
                                  for f in all_findings if f.rule not in mapped_rules],
            "note": "Absence of scanner findings is not a pass. Manual attestations are supplied by the reviewer, not independently verified."}
