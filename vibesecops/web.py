"""Read-only header review for an explicitly specified loopback web page."""
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import re
from urllib.parse import urlsplit
from .report import Finding

LOOPBACK = {"127.0.0.1", "::1"}


def validate_url(url):
    if not isinstance(url, str) or any(ord(c) < 33 or ord(c) > 126 for c in url):
        raise ValueError("URL must contain only visible ASCII characters")
    target = urlsplit(url)
    if (target.scheme not in {"http", "https"} or target.hostname not in LOOPBACK
            or target.username is not None or target.password is not None
            or target.query or target.fragment or target.path.startswith("//")
            or any(ord(c) < 33 or ord(c) > 126 for c in target.path)
            or "\\" in target.path):
        raise ValueError("URL must use a literal loopback HTTP(S) host and a path without query or fragment")
    if target.port == 0:
        raise ValueError("Port must be nonzero")
    return target


REFERRER_VALUES = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
                   "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}
FRAME_HOST = re.compile(r"^(?:https?://)?(?:\*\.)?[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::(?:[0-9]+|\*))?(?:/[^\s]*)?$", re.I)


def csp_directives(headers):
    """Parse directive tokens conservatively; first duplicate directive wins within a policy."""
    policies = []
    for header in headers:
        directives = {}
        for part in header.split(";"):
            tokens = part.strip().lower().split()
            if tokens:
                directives.setdefault(tokens[0], tokens[1:])
        if directives:
            policies.append(directives)
    return policies


def restricted_frame_sources(sources):
    if sources == ["'none'"]:
        return True
    return bool(sources) and all(token == "'self'" or bool(FRAME_HOST.fullmatch(token)) for token in sources)


def active_hsts(headers):
    # Multiple STS field values or duplicate max-age directives are ambiguous.
    if len(headers) != 1:
        return False
    ages = []
    for directive in headers[0].split(";"):
        key, separator, value = directive.strip().partition("=")
        if key.strip().lower() == "max-age":
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] == '"':
                value = value[1:-1]
            if not separator or not re.fullmatch(r"[0-9]+", value):
                return False
            ages.append(value)
    return len(ages) == 1 and any(char != "0" for char in ages[0])


def review_headers(headers, location, https):
    findings = []
    grouped = {}
    for name, value in headers:
        grouped.setdefault(name.lower(), []).append(value)
    def add(rule, severity, message, recommendation):
        findings.append(Finding(rule, severity, location, 0, message, recommendation))
    policies = csp_directives(grouped.get("content-security-policy", []))
    if not policies:
        add("CSP_MISSING", "medium", "No nonempty Content-Security-Policy directive is declared.",
            "Deploy a tested, restrictive policy appropriate to the application.")
    elif any("'unsafe-eval'" in sources for policy in policies for sources in policy.values()):
        add("CSP_UNSAFE_EVAL", "medium", "CSP contains unsafe-eval.",
            "Remove unsafe-eval where possible and avoid dynamic code execution.")
    xfo = grouped.get("x-frame-options", [])
    frame_policies = [policy["frame-ancestors"] for policy in policies if "frame-ancestors" in policy]
    if frame_policies:
        # CSP frame-ancestors takes precedence over X-Frame-Options in supporting browsers.
        restricted = any(restricted_frame_sources(sources) for sources in frame_policies)
    else:
        restricted = len(xfo) == 1 and xfo[0].strip().upper() in {"DENY", "SAMEORIGIN"}
    if not restricted:
        add("FRAME_PROTECTION_REVIEW", "medium", "No recognized restrictive framing policy is declared.",
            "Configure a restrictive CSP frame-ancestors or X-Frame-Options as appropriate.")
    if not any(v.strip().lower() == "nosniff" for v in grouped.get("x-content-type-options", [])):
        add("NOSNIFF_MISSING", "low", "X-Content-Type-Options: nosniff is absent.",
            "Set nosniff and return accurate Content-Type values.")
    referrer_tokens = [token.strip().lower() for value in grouped.get("referrer-policy", []) for token in value.split(",")]
    if not any(token in REFERRER_VALUES for token in referrer_tokens):
        add("REFERRER_POLICY_MISSING", "low", "No recognized Referrer-Policy value is declared.",
            "Set an explicit policy appropriate to the application's privacy requirements.")
    if https:
        hsts = grouped.get("strict-transport-security", [])
        if not hsts:
            add("HSTS_MISSING", "medium", "HTTPS response does not declare HSTS.",
                "Configure HSTS after confirming HTTPS readiness.")
        elif not active_hsts(hsts):
            add("HSTS_INVALID_REVIEW", "medium", "HSTS is disabled, malformed or ambiguously declared.",
                "Configure a single valid Strict-Transport-Security value with positive max-age.")
    origins = grouped.get("access-control-allow-origin", [])
    credentials = grouped.get("access-control-allow-credentials", [])
    if any(v.strip() == "*" for v in origins):
        add("WILDCARD_CORS_REVIEW", "medium", "Response declares wildcard CORS origin.",
            "Review whether broad cross-origin access is intentional.")
        if any(v.strip().lower() == "true" for v in credentials):
            add("CORS_CREDENTIAL_CONFIG", "high", "Wildcard origin and credential allowance are declared together.",
                "Use explicit trusted origins and verify browser credential behavior.")
    for index, cookie in enumerate(grouped.get("set-cookie", []), 1):
        attributes = {}
        for attr in cookie.split(";")[1:]:
            key, _, value = attr.strip().partition("=")
            attributes[key.lower()] = value.strip().lower()
        # Neither cookie name nor value is included in findings.
        if "httponly" not in attributes:
            add("COOKIE_HTTPONLY_REVIEW", "medium", f"Cookie #{index} lacks HttpOnly.",
                "Set HttpOnly on session cookies unless client-side access is deliberately required.")
        if "samesite" not in attributes or attributes.get("samesite") not in {"strict", "lax", "none"}:
            add("COOKIE_SAMESITE_REVIEW", "low", f"Cookie #{index} has missing or unrecognized SameSite.",
                "Choose an explicit SameSite policy appropriate to the flow.")
        if ("secure" not in attributes and (https or attributes.get("samesite") == "none")):
            add("COOKIE_SECURE_REVIEW", "medium", f"Cookie #{index} lacks Secure.",
                "Use Secure for session cookies transmitted over HTTPS.")
    return findings


def scan_web(url, timeout=3.0):
    if not 0 < timeout <= 10:
        raise ValueError("Timeout must be greater than 0 and at most 10 seconds")
    target = validate_url(url)
    port = target.port or (443 if target.scheme == "https" else 80)
    connection_type = HTTPSConnection if target.scheme == "https" else HTTPConnection
    connection = connection_type(target.hostname, port, timeout=timeout)
    try:
        connection.request("GET", target.path or "/", headers={"User-Agent": "VibeSecOps/0.2.1"})
        response = connection.getresponse()
        headers = response.getheaders()
        status = response.status
        response.close()
    except (OSError, HTTPException) as error:
        raise ValueError("Local web request failed; verify the service is running") from error
    finally:
        connection.close()
    findings = review_headers(headers, url, target.scheme == "https")
    if not 200 <= status < 300:
        findings.append(Finding("RESPONSE_REVIEW", "info", url, 0,
                                f"Response status was {status}; redirects were not followed.",
                                "Review headers on an intended successful route."))
    return findings, {"requests": 1, "status": status, "redirects_followed": 0, "response_body_collected": False}
