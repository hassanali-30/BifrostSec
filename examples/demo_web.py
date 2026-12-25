"""Local header fixture for a read-only VibeSecOps web review."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class DemoWeb(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302 if self.path == "/redirect" else 200)
        if self.path == "/redirect":
            self.send_header("Location", "https://example.invalid")
        if self.path == "/secure":
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Set-Cookie", "demo=synthetic; HttpOnly; SameSite=Lax")
        else:
            self.send_header("Set-Cookie", "demo=synthetic")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass

if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 8766), DemoWeb) as server:
        print("Synthetic website listening on http://127.0.0.1:8766", flush=True)
        server.serve_forever()
