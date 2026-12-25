from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vibesecops.checklist import CONTROLS, checklist_report, validate_evidence
from vibesecops.cli import main
from vibesecops.report import Finding
from vibesecops.source import line_rules, python_rules, scan_tree


class ChecklistTests(unittest.TestCase):
    def row(self, report, control_id):
        return report["controls"][control_id - 1]

    def test_exact_control_count_and_order(self):
        self.assertEqual([c.id for c in CONTROLS], list(range(1, 28)))
        self.assertEqual(CONTROLS[0].title, "Login that's secure")
        self.assertEqual(CONTROLS[17].title, "Webhooks signed")
        self.assertEqual(CONTROLS[-1].title, "Try to break")

    def test_no_findings_is_not_a_pass(self):
        r = checklist_report([], {})
        self.assertEqual(r["summary"]["not_verified"], 27)
        self.assertEqual(r["summary"]["manual_pass"], 0)

    def test_secret_finding_maps_to_controls(self):
        f = Finding("HARDCODED_SECRET_REVIEW", "high", "example.js", 3, "redacted", "rotate")
        r = checklist_report([f], {})
        for control in (2, 20, 25):
            self.assertEqual(self.row(r, control)["status"], "attention_required")
            self.assertEqual(self.row(r, control)["findings"][0]["line"], 3)

    def test_manual_evidence_is_distinguished(self):
        evidence = validate_evidence({"18": {"status":"passed", "reference":"TEST-WEBHOOK-01"}})
        r = checklist_report([], {}, evidence)
        self.assertEqual(self.row(r, 18)["status"], "manual_pass")
        self.assertIn("not independently verified", r["note"])

    def test_finding_prevents_manual_pass(self):
        evidence = validate_evidence({"2": {"status":"passed", "reference":"PR-1"}})
        f = Finding("HARDCODED_SECRET_REVIEW", "high", "example.js", 1, "redacted", "rotate")
        self.assertEqual(self.row(checklist_report([f], {}, evidence), 2)["status"], "attention_required")

    def test_manual_failure_precedence(self):
        evidence = validate_evidence({"2": {"status":"failed", "reference":"ISSUE-2"}})
        f = Finding("HARDCODED_SECRET_REVIEW", "high", "example.js", 1, "redacted", "rotate")
        self.assertEqual(self.row(checklist_report([f], {}, evidence), 2)["status"], "manual_fail")

    def test_not_applicable(self):
        evidence = validate_evidence({"16": {"status":"not_applicable", "reference":"NO-UPLOADS"}})
        self.assertEqual(self.row(checklist_report([], {}, evidence), 16)["status"], "not_applicable")

    def test_unmapped_findings_preserved(self):
        f = Finding("OTHER_RULE", "medium", "test.py", 1, "finding", "review")
        self.assertEqual(checklist_report([f], {})["unmapped_findings"][0]["rule"], "OTHER_RULE")

    def test_invalid_evidence(self):
        for document in ([], {"28":{"status":"passed","reference":"X"}}, {"1":{"status":"unknown","reference":"X"}},
                         {"1":{"status":"passed","reference":"https://secret.example/path"}},
                         {"1":{"status":"passed"}}, {"01":{"status":"passed","reference":"X"}}):
            with self.subTest(document=document), self.assertRaises(ValueError):
                validate_evidence(document)

    def test_checklist_cli(self):
        with redirect_stdout(StringIO()) as stdout:
            self.assertEqual(main(["checklist", "examples/sample_app", "--fail-on", "none"]), 0)
            self.assertEqual(len(json.loads(stdout.getvalue())["controls"]), 27)

    def test_strict_completion_gate(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(main(["checklist", "examples/sample_app", "--require-complete"]), 1)

    def test_evidence_failure_gate(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            path = Path(tmp) / "evidence.json"
            path.write_text(json.dumps({"18":{"status":"failed","reference":"TEST-18"}}))
            self.assertEqual(main(["checklist","examples/sample_app","--evidence",str(path),"--fail-on","none"]),1)

    def test_complete_manual_evidence(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as stdout:
            path = Path(tmp) / "evidence.json"
            path.write_text(json.dumps({str(i):{"status":"passed","reference":f"TEST-{i}"} for i in range(1,28)}))
            self.assertEqual(main(["checklist","examples/sample_app","--evidence",str(path),"--require-complete"]),0)
            self.assertEqual(json.loads(stdout.getvalue())["summary"]["manual_pass"], 27)

    def test_invalid_evidence_cli(self):
        with TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            path = Path(tmp) / "evidence.json"
            path.write_text("[]")
            self.assertEqual(main(["checklist", "examples/sample_app", "--evidence", str(path)]), 2)

    def test_database_embedded_credential_redacted(self):
        secret = "synthetic-db-password"
        findings = line_rules(f'DATABASE_URL="postgresql://demo:{secret}@localhost/db"', ".env", ".env", True)
        self.assertIn("DATABASE_CREDENTIAL_REVIEW", {f.rule for f in findings})
        self.assertNotIn(secret, str(findings))

    def test_csrf_disabled(self):
        self.assertIn("CSRF_DISABLED_REVIEW", {f.rule for f in line_rules("WTF_CSRF_ENABLED = False", "app.py", ".py")})
        self.assertIn("CSRF_DISABLED_REVIEW", {f.rule for f in line_rules("@csrf_exempt", "app.py", ".py")})

    def test_weak_password_hash(self):
        self.assertIn("PASSWORD_HASH_REVIEW", {f.rule for f in python_rules("hashlib.sha256(password.encode())", "app.py")})

    def test_document_hash_not_password_hash(self):
        self.assertNotIn("PASSWORD_HASH_REVIEW", {f.rule for f in python_rules("hashlib.sha256(document)", "app.py")})

    def test_public_sensitive_file(self):
        with TemporaryDirectory() as tmp:
            public = Path(tmp) / "public"
            public.mkdir()
            (public / "backup.sql").write_text("-- synthetic")
            (public / ".env.example").write_text("API_KEY=your-api-key")
            findings, _ = scan_tree(tmp)
            matches = [f for f in findings if f.rule == "PUBLIC_SENSITIVE_FILE_REVIEW"]
            self.assertEqual([f.location for f in matches], ["public/backup.sql"])


    def test_hsts_invalid_maps_to_transport_and_headers(self):
        item = Finding("HSTS_INVALID_REVIEW", "medium", "https://127.0.0.1", 0, "invalid", "fix")
        report = checklist_report([item], {})
        self.assertEqual(self.row(report, 4)["status"], "attention_required")
        self.assertEqual(self.row(report, 12)["status"], "attention_required")
