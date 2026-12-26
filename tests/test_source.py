import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from vibesecops.report import json_report, sarif_report
from vibesecops.source import line_rules, python_rules, scan_tree


class SourceTests(unittest.TestCase):
    def rules(self, text, suffix=".js", env=False):
        return {f.rule for f in line_rules(text, "fixture" + suffix, suffix, env)}

    def py_rules(self, text):
        return {f.rule for f in python_rules(text, "fixture.py")}

    def test_hardcoded_secret(self):
        self.assertIn("HARDCODED_SECRET_REVIEW", self.rules('const API_KEY = "synthetic-credential-123";'))

    def test_placeholder_ignored(self):
        self.assertNotIn("HARDCODED_SECRET_REVIEW", self.rules("API_KEY=your-api-key", env=True))

    def test_env_reference_ignored(self):
        self.assertNotIn("HARDCODED_SECRET_REVIEW", self.rules("API_KEY = process.env.API_KEY"))

    def test_public_variable(self):
        self.assertIn("PUBLIC_SECRET_VARIABLE", self.rules('NEXT_PUBLIC_API_KEY="placeholder"', env=True))

    def test_secret_redaction(self):
        text = 'API_KEY="synthetic-credential-123"'
        matches = line_rules(text, ".env", ".env", True)
        self.assertNotIn("synthetic-credential-123", json.dumps(json_report("source", matches, {})))
        self.assertNotIn("synthetic-credential-123", json.dumps(sarif_report(matches)))

    def test_private_key_marker(self):
        self.assertIn("PRIVATE_KEY_MATERIAL", self.rules('value="-----BEGIN PRIVATE KEY-----"'))

    def test_js_eval(self):
        self.assertIn("DYNAMIC_CODE_EXECUTION", self.rules("eval(payload);"))

    def test_modern_javascript_extensions_are_scanned(self):
        for filename in ("app.mjs", "app.cjs", "App.vue", "Page.svelte", "Page.astro"):
            with self.subTest(filename=filename), TemporaryDirectory() as tmp:
                (Path(tmp) / filename).write_text("eval(payload)\n")
                findings, coverage = scan_tree(tmp)
                self.assertEqual(coverage["files_scanned"], 1)
                self.assertIn("DYNAMIC_CODE_EXECUTION", {item.rule for item in findings})

    def test_unsafe_html(self):
        self.assertIn("DOM_HTML_SINK", self.rules("element.innerHTML = value"))

    def test_safe_html(self):
        self.assertNotIn("DOM_HTML_SINK", self.rules("element.textContent = value"))

    def test_browser_token_storage(self):
        self.assertIn("BROWSER_CREDENTIAL_STORAGE", self.rules('localStorage.setItem("accessToken", value)'))

    def test_wildcard_cors(self):
        self.assertIn("WILDCARD_CORS_REVIEW", self.rules('const cors = {origin: "*"}'))

    def test_tls_disabled_node(self):
        self.assertIn("TLS_VERIFICATION_DISABLED", self.rules("NODE_TLS_REJECT_UNAUTHORIZED=0", env=True))

    def test_debug_config(self):
        self.assertIn("INSECURE_CONFIG_REVIEW", self.rules("DEBUG=true", env=True))

    def test_python_eval(self):
        self.assertIn("DYNAMIC_CODE_EXECUTION", self.py_rules("eval(data)"))

    def test_python_shell(self):
        self.assertIn("SHELL_EXECUTION_REVIEW", self.py_rules("subprocess.run(command, shell=True)"))

    def test_python_no_shell(self):
        self.assertNotIn("SHELL_EXECUTION_REVIEW", self.py_rules("subprocess.run(args, shell=False)"))

    def test_python_tls(self):
        self.assertIn("TLS_VERIFICATION_DISABLED", self.py_rules("requests.get(url, verify=False)"))

    def test_python_sql(self):
        self.assertIn("SQL_CONSTRUCTION_REVIEW", self.py_rules('cursor.execute(f"SELECT * FROM t WHERE id={value}")'))

    def test_python_parameterized_sql(self):
        self.assertNotIn("SQL_CONSTRUCTION_REVIEW", self.py_rules('cursor.execute("SELECT id FROM t WHERE id=?", (value,))'))

    def test_python_debug(self):
        self.assertIn("DEBUG_SERVER_REVIEW", self.py_rules("app.run(debug=True)"))

    def test_pickle(self):
        self.assertIn("UNSAFE_DESERIALIZATION_REVIEW", self.py_rules("pickle.loads(data)"))

    def test_malformed_python(self):
        self.assertIn("PYTHON_PARSE_INCOMPLETE", self.py_rules("def broken("))

    def test_scan_skips_dependency_folder(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.js").write_text("eval(data)")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "ignored.js").write_text("eval(ignored)")
            findings, coverage = scan_tree(root)
            self.assertEqual(coverage["files_scanned"], 1)
            self.assertEqual({f.location for f in findings}, {"app.js"})

    def test_oversize_files_reported(self):
        with TemporaryDirectory() as tmp, patch("vibesecops.source.MAX_FILE_BYTES", 5):
            (Path(tmp) / "oversize.js").write_text("eval(payload)")
            findings, coverage = scan_tree(tmp)
            self.assertEqual(coverage["files_skipped"], 1)
            self.assertIn("SOURCE_READ_INCOMPLETE", {f.rule for f in findings})

    def test_symlinks_not_followed(self):
        with TemporaryDirectory() as tmp, TemporaryDirectory() as outside:
            target = Path(outside) / "private.js"
            target.write_text("eval(payload)")
            (Path(tmp) / "link.js").symlink_to(target)
            findings, coverage = scan_tree(tmp)
            self.assertEqual(coverage["files_scanned"], 0)
            self.assertNotIn("DYNAMIC_CODE_EXECUTION", {f.rule for f in findings})

    def test_file_limit_reported(self):
        with TemporaryDirectory() as tmp, patch("vibesecops.source.MAX_FILES", 1):
            for name in ("a.js", "b.js"):
                (Path(tmp) / name).write_text("const a = 1")
            findings, coverage = scan_tree(tmp)
            self.assertTrue(coverage["truncated"])
            self.assertIn("SCAN_LIMIT", {f.rule for f in findings})

    def test_empty_tree_fails_coverage(self):
        with TemporaryDirectory() as tmp:
            findings, coverage = scan_tree(tmp)
            self.assertEqual(coverage["files_scanned"], 0)
            self.assertIn("NO_SUPPORTED_FILES", {f.rule for f in findings if f.severity == "high"})

    def test_clean_sample(self):
        findings, coverage = scan_tree("examples/sample_app")
        self.assertEqual(coverage["files_scanned"], 3)
        self.assertEqual(findings, [])


    def test_linked_directory_reported_incomplete(self):
        with TemporaryDirectory() as tmp, TemporaryDirectory() as outside:
            root = Path(tmp)
            (root / "app.py").write_text("x = 1")
            (Path(outside) / "external.py").write_text("eval(data)")
            (root / "linked").symlink_to(outside, target_is_directory=True)
            findings, coverage = scan_tree(root)
            self.assertEqual(coverage["files_scanned"], 1)
            self.assertEqual(coverage["linked_directories_skipped"], 1)
            self.assertIn("SOURCE_READ_INCOMPLETE", {f.rule for f in findings})
            self.assertNotIn("DYNAMIC_CODE_EXECUTION", {f.rule for f in findings})
