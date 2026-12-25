from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from vibesecops.cli import main


class CliTests(unittest.TestCase):
    def test_positive_cli(self):
        with redirect_stdout(StringIO()) as stdout:
            self.assertEqual(main(["source", "examples/sample_app"]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["summary"]["high"], 0)

    def test_negative_cli(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as stdout:
            (Path(tmp) / "bad.js").write_text("eval(input)")
            self.assertEqual(main(["source", tmp]), 1)
            self.assertEqual(json.loads(stdout.getvalue())["summary"]["high"], 1)

    def test_sarif_format(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as stdout:
            (Path(tmp) / "bad.js").write_text("eval(input)")
            self.assertEqual(main(["source", tmp, "--format", "sarif"]), 1)
            data = json.loads(stdout.getvalue())
            self.assertEqual(data["version"], "2.1.0")
            self.assertEqual(data["runs"][0]["results"][0]["ruleId"], "DYNAMIC_CODE_EXECUTION")

    def test_output_does_not_overwrite(self):
        with TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            path = Path(tmp) / "existing.js"
            path.write_text("const x = 1")
            self.assertEqual(main(["source", tmp, "--output", str(path)]), 2)
            self.assertEqual(path.read_text(), "const x = 1")

    def test_remote_cli_denied(self):
        with redirect_stderr(StringIO()):
            self.assertEqual(main(["web", "https://example.test"]), 2)

    def test_fail_threshold_none(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            (Path(tmp) / "bad.js").write_text("eval(input)")
            self.assertEqual(main(["source", tmp, "--fail-on", "none"]), 0)
