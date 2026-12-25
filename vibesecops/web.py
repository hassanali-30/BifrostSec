"""Read-only header review for an explicitly specified loopback web page."""
from http.client import HTTPConnection, HTTPSConnection, HTTPException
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


def review_headers(headers, location, https):
    findings = []
    grouped = {}
    for name, value in headers:
        grouped.setdefault(name.lower(), []).append(value)
    def add(rule, severity, message, recommendation):
        findings.append(Finding(rule, severity, location, 0, message, recommendation))
    csp = ";".join(grouped.get("content-security-policy", [])).lower()
    directives = {part.strip().split()[0] for part in csp.split(";") if part.strip()}
    if not csp.strip():
        add("CSP_MISSING", "medium", "Content-Security-Policy header is absent.",
            "Deploy a tested, restrictive policy appropriate to the application.")
    elif "'unsafe-eval'" in csp:
        add("CSP_UNSAFE_EVAL", "medium", "CSP contains unsafe-eval.",
            "Remove unsafe-eval where possible and avoid dynamic code execution.")
    xfo = grouped.get("x-frame-options", [])
    if "frame-ancestors" not in directives and not any(v.strip().upper() in {"DENY", "SAMEORIGIN"} for v in xfo):
        add("FRAME_PROTECTION_REVIEW", "medium", "No recognized framing restriction is declared.",
            "Configure CSP frame-ancestors or X-Frame-Options as appropriate.")
    if not any(v.strip().lower() == "nosniff" for v in grouped.get("x-content-type-options", [])):
        add("NOSNIFF_MISSING", "low", "X-Content-Type-Options: nosniff is absent.",
            "Set nosniff and return accurate Content-Type values.")
    if not grouped.get("referrer-policy"):
        add("REFERRER_POLICY_MISSING", "low", "Referrer-Policy header is absent.",
            "Set an explicit policy appropriate to the application's privacy requirements.")
    if https and not grouped.get("strict-transport-security"):
        add("HSTS_MISSING", "medium", "HTTPS response does not declare HSTS.",
            "Configure HSTS after confirming HTTPS readiness.")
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
        connection.request("GET", target.path or "/", headers={"User-Agent": "VibeSecOps/0.2"})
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
