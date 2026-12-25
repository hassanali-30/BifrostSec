from http.server import ThreadingHTTPServer
from threading import Thread
import unittest
from vibesecops.web import review_headers, scan_web, validate_url
from examples.demo_web import DemoWeb


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DemoWeb)
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def rules(self, headers, https=False):
        return {f.rule for f in review_headers(headers, self.base, https)}

    def test_secure_fixture(self):
        findings, coverage = scan_web(self.base + "/secure")
        self.assertEqual(findings, [])
        self.assertEqual(coverage["status"], 200)

    def test_missing_headers(self):
        findings, coverage = scan_web(self.base + "/insecure")
        self.assertIn("CSP_MISSING", {f.rule for f in findings})
        self.assertIn("COOKIE_HTTPONLY_REVIEW", {f.rule for f in findings})
        self.assertFalse(coverage["response_body_collected"])

    def test_redirect_not_followed(self):
        findings, coverage = scan_web(self.base + "/redirect")
        self.assertEqual(coverage["status"], 302)
        self.assertEqual(coverage["redirects_followed"], 0)

    def test_remote_origin_rejected(self):
        for url in ("https://example.test", "http://localhost", "http://127.0.0.1@example.test",
                    "http://127.0.0.1:0", "http://127.0.0.1/?token=x", "http://127.0.0.1/#f",
                    "http://127.0.0.1/a\n", "http://127.0.0.1//example.test"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_url(url)

    def test_ipv6_loopback(self):
        self.assertEqual(validate_url("http://[::1]:8766/path").hostname, "::1")

    def test_cors_credentials(self):
        self.assertIn("CORS_CREDENTIAL_CONFIG", self.rules([("Access-Control-Allow-Origin","*"),
                                                          ("Access-Control-Allow-Credentials","true")]))

    def test_cookie_value_redacted(self):
        findings = review_headers([("Set-Cookie","session=synthetic-cookie-value")], self.base, True)
        self.assertNotIn("synthetic-cookie-value", str(findings))
        self.assertNotIn("session=", str(findings))

    def test_multiple_cookies(self):
        findings = review_headers([("Set-Cookie","a=x"),("Set-Cookie","a=y; HttpOnly; SameSite=Lax")], self.base, False)
        self.assertEqual(sum(f.rule == "COOKIE_HTTPONLY_REVIEW" for f in findings), 1)

    def test_hsts_only_https(self):
        self.assertNotIn("HSTS_MISSING", self.rules([]))
        self.assertIn("HSTS_MISSING", self.rules([], True))

    def test_csp_eval(self):
        self.assertIn("CSP_UNSAFE_EVAL", self.rules([("Content-Security-Policy", "script-src 'unsafe-eval'")]))

    def test_secure_cookie_on_https(self):
        self.assertIn("COOKIE_SECURE_REVIEW", self.rules([("Set-Cookie","a=x; HttpOnly; SameSite=Lax")], True))

    def test_samesite_none_requires_secure(self):
        self.assertIn("COOKIE_SECURE_REVIEW", self.rules([("Set-Cookie","a=x; SameSite=None")]))


    def test_hsts_zero_is_not_active(self):
        self.assertIn("HSTS_INVALID_REVIEW", self.rules([("Strict-Transport-Security", "max-age=0")], True))

    def test_valid_hsts(self):
        self.assertNotIn("HSTS_INVALID_REVIEW", self.rules([("Strict-Transport-Security", "max-age=31536000; includeSubDomains")], True))

    def test_hsts_malformed_or_duplicate(self):
        for headers in ([("Strict-Transport-Security", "max-age=abc")],
                        [("Strict-Transport-Security", "max-age=31536000; max-age=0")],
                        [("Strict-Transport-Security", "max-age=1"), ("Strict-Transport-Security", "max-age=0")]):
            with self.subTest(headers=headers):
                self.assertIn("HSTS_INVALID_REVIEW", self.rules(headers, True))

    def test_frame_ancestors_wildcard_overrides_xfo(self):
        self.assertIn("FRAME_PROTECTION_REVIEW", self.rules([("Content-Security-Policy", "frame-ancestors *"),
                                                           ("X-Frame-Options", "DENY")]))

    def test_frame_ancestors_empty(self):
        self.assertIn("FRAME_PROTECTION_REVIEW", self.rules([("Content-Security-Policy", "frame-ancestors")]))

    def test_restrictive_frame_ancestors(self):
        for value in ("frame-ancestors 'none'", "frame-ancestors 'self' https://app.example.test"):
            self.assertNotIn("FRAME_PROTECTION_REVIEW", self.rules([("Content-Security-Policy", value)]))

    def test_blank_referrer_policy(self):
        for value in ("", " ", "not-a-policy"):
            self.assertIn("REFERRER_POLICY_MISSING", self.rules([("Referrer-Policy", value)]))

    def test_blank_csp_directives(self):
        self.assertIn("CSP_MISSING", self.rules([("Content-Security-Policy", " ; ; ")]))
