from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vibesecops.history import scan_history
from vibesecops.cli import main


@unittest.skipUnless(shutil.which("git"), "Git CLI is required for history integration tests")
class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic test fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.root / ".env").write_text("API_KEY=synthetic-history-credential-123\n")
        self.git("add", ".env")
        self.git("commit", "-qm", "Synthetic fixture containing a fake credential")
        (self.root / ".env").write_text("API_KEY=your-api-key\n")
        self.git("add", ".env")
        self.git("commit", "-qm", "Replace fake credential with placeholder")

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True, text=True).stdout

    def test_removed_credential_detected(self):
        findings, coverage = scan_history(self.root)
        self.assertEqual(coverage["commits_reviewed"], 2)
        self.assertEqual(len([f for f in findings if f.rule == "HISTORY_SECRET_REVIEW"]), 1)
        self.assertNotIn("synthetic-history-credential-123", str(findings))
        self.assertTrue(findings[0].location.startswith("git:"))

    def test_commit_limit(self):
        findings, coverage = scan_history(self.root, 1)
        self.assertEqual(coverage["commits_reviewed"], 1)
        self.assertNotIn("HISTORY_SECRET_REVIEW", {f.rule for f in findings})

    def test_patch_limit(self):
        with patch("vibesecops.history.MAX_PATCH_BYTES", 10):
            findings, coverage = scan_history(self.root)
        self.assertTrue(coverage["truncated"])
        self.assertIn("HISTORY_SCAN_LIMIT", {f.rule for f in findings})

    def test_invalid_commit_limits(self):
        for n in (0, 101, True):
            with self.subTest(n=n), self.assertRaises(ValueError):
                scan_history(self.root, n)

    def test_history_cli_and_checklist(self):
        with redirect_stdout(StringIO()) as output:
            self.assertEqual(main(["checklist", str(self.root), "--history"]), 1)
            r = json.loads(output.getvalue())
        self.assertEqual(r["controls"][23]["status"], "attention_required")
        self.assertEqual(r["controls"][24]["status"], "attention_required")
        self.assertNotIn("synthetic-history-credential-123", output.getvalue())


    def test_unicode_and_space_path(self):
        subdir = self.root / "café test"
        subdir.mkdir()
        (subdir / ".env").write_text("API_KEY=synthetic-unicode-credential-123\n")
        self.git("add", ".")
        self.git("commit", "-qm", "Synthetic unicode path")
        findings, coverage = scan_history(self.root)
        self.assertIn("café test/.env", [item.location.split(":", 2)[-1] for item in findings])
        self.assertNotIn("synthetic-unicode-credential-123", str(findings))
