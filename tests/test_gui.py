"""Smoke tests for the local browser GUI."""
import json
from io import BytesIO
import re
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from zipfile import ZipFile

from vibesecops.gui import Handler


class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def post(self, payload):
        req = Request(self.base + "/scan", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
        return urlopen(req, timeout=10)

    def post_files(self, files, endpoint="/scan-upload"):
        boundary = "----BifrostSecGuiTestBoundary"
        chunks = [f"--{boundary}\r\nContent-Disposition: form-data; name=\"mode\"\r\n\r\nsource\r\n".encode()]
        for name, content in files:
            chunks.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\n"
                           "Content-Type: application/octet-stream\r\n\r\n").encode())
            chunks.extend([content, b"\r\n"])
        chunks.append(f"--{boundary}--\r\n".encode())
        req = Request(self.base + endpoint, data=b"".join(chunks),
                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
        return urlopen(req, timeout=10)

    def test_page_renders_all_27_controls(self):
        page = urlopen(self.base + "/", timeout=5).read().decode()
        ids = re.findall(r'class="control"><b>(\d{2})</b>', page)
        self.assertEqual(ids, [f"{i:02d}" for i in range(1, 28)])
        self.assertIn("27-point application security checklist", page)
        self.assertIn("No supported source files found", page)
        self.assertLess(page.index('<details class="control-details">'),
                        page.index('class="control"><b>01</b>'))

    def test_source_scan_returns_json(self):
        with self.post({"mode": "source", "directory": "examples/sample_app"}) as response:
            report = json.load(response)
        self.assertEqual(report["kind"], "source")
        self.assertGreater(report["coverage"]["files_scanned"], 0)

    def test_remote_web_url_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "web", "url": "http://example.com"})
        self.assertEqual(caught.exception.code, 400)

    def test_empty_project_path_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "source", "directory": "   "})
        self.assertEqual(caught.exception.code, 400)
    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "unknown"})
        self.assertEqual(caught.exception.code, 400)

    def test_selected_file_upload_is_scanned_locally(self):
        with self.post_files([("sample.py", b"value = 1\n")]) as response:
            report = json.load(response)
        self.assertEqual(report["kind"], "source")
        self.assertEqual(report["coverage"]["files_scanned"], 1)

    def test_upload_rejects_parent_path(self):
        with self.assertRaises(HTTPError) as caught:
            self.post_files([("../outside.py", b"value = 1\n")])
        self.assertEqual(caught.exception.code, 400)

    def test_fix_download_changes_copy_and_rescans_it(self):
        original = b"app.run(debug=True)\nvalue = eval('1')\n"
        with self.post_files([("app.py", original)], "/fix-upload") as response:
            archive_bytes = response.read()
            self.assertEqual(response.headers["X-Bifrost-Fixes"], "1")
        with ZipFile(BytesIO(archive_bytes)) as archive:
            fixed = archive.read("app.py").decode()
            report = json.loads(archive.read("BIFROSTSEC_QA_FIX_REPORT.json"))
        self.assertIn("debug=False", fixed)
        self.assertEqual(report["before"]["summary"]["high"], 1)
        self.assertEqual(report["after"]["summary"]["high"], 1)
        self.assertEqual(report["safe_fixes_applied"][0]["rule"], "DEBUG_SERVER_REVIEW")

    def test_fix_upload_explains_unsupported_selection(self):
        with self.assertRaises(HTTPError) as caught:
            self.post_files([("notes.md", b"just notes\n")], "/fix-upload")
        self.assertEqual(caught.exception.code, 400)
        message = json.loads(caught.exception.read())
        self.assertIn("No supported source files were found", message["error"])


if __name__ == "__main__":
    unittest.main()
