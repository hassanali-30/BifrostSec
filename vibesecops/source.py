"""Bounded static source review with no source execution or network access."""
import ast
import os
from pathlib import Path
from urllib.parse import urlsplit
import re

from .report import Finding

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", ".envs", "__pycache__",
             "dist", "build", "vendor", ".next", ".cache", "coverage"}
TEXT_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html",
                 ".vue", ".svelte", ".astro", ".json", ".yaml", ".yml", ".toml",
                 ".ini", ".cfg", ".properties", ".sql", ".sh", ".php", ".java",
                 ".go", ".rs", ".cs", ".rb", ".kt", ".swift", ".xml"}
JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".vue", ".svelte", ".astro"}
MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 5000
SECRET_NAME = re.compile(r"(?:secret|api[_-]?key|access[_-]?token|auth[_-]?token|password|private[_-]?key|client[_-]?secret)", re.I)
ASSIGNMENT = re.compile(r'''(?<![\w-])["']?([A-Za-z_][\w-]*)["']?\s*[:=]\s*(?:["']([^"'\r\n]{1,512})["']|([^\s#,;}{]{1,512}))''')
ENV_PUBLIC = re.compile(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)", re.I)
PLACEHOLDERS = {"", "changeme", "change-me", "replace-me", "placeholder", "example", "dummy",
                "your-api-key", "your-secret", "your-token", "none", "null", "true", "false"}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")


def is_placeholder(value):
    lower = value.strip().lower()
    return (lower in PLACEHOLDERS or lower.startswith(("your_", "your-", "example_", "example-",
                                                       "dummy_", "dummy-", "placeholder_", "${", "$(",
                                                       "process.env.", "os.getenv(", "os.environ["))
            or (lower.startswith("<") and lower.endswith(">"))
            or (len(lower) > 3 and len(set(lower)) == 1))


def finding(rule, severity, path, line, message, recommendation):
    return Finding(rule, severity, path, line, message, recommendation)


def line_rules(text, path, suffix, env_file=False):
    results = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "/*", "*", "<!--")):
            if not PRIVATE_KEY.search(line):
                continue
        if PRIVATE_KEY.search(line):
            results.append(finding("PRIVATE_KEY_MATERIAL", "high", path, number,
                                   "Private key material marker found; the key content is redacted.",
                                   "Remove and rotate any real key; use a secret store."))
        for match in ASSIGNMENT.finditer(line):
            name, quoted, bare = match.groups()
            value = quoted if quoted is not None else bare
            if SECRET_NAME.search(name) and ENV_PUBLIC.match(name):
                results.append(finding("PUBLIC_SECRET_VARIABLE", "high", path, number,
                                       "Secret-like configuration uses a client-exposed variable prefix.",
                                       "Keep secrets server-side and expose only public configuration."))
            if name.upper() in {"DATABASE_URL", "DB_URL", "DB_CONNECTION_STRING"} and value:
                try:
                    db = urlsplit(value)
                    embedded_password = db.scheme in {"postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss"} and db.password is not None and not is_placeholder(db.password)
                except ValueError:
                    embedded_password = False
                if embedded_password:
                    results.append(finding("DATABASE_CREDENTIAL_REVIEW", "high", path, number,
                                           "Database connection string appears to contain an embedded credential; value redacted.",
                                           "Use a secret manager and least-privilege database credentials."))
            if not SECRET_NAME.search(name):
                continue
            # Bare values are considered literals only in configuration files; code identifiers are not.
            if quoted is None and not env_file and suffix not in {".yaml", ".yml", ".toml", ".ini", ".cfg", ".properties"}:
                continue
            if value and len(value) >= 8 and not is_placeholder(value):
                results.append(finding("HARDCODED_SECRET_REVIEW", "high", path, number,
                                       "Potential hard-coded credential detected; value redacted.",
                                       "Verify whether it is real, rotate if exposed, and use a secret manager."))
        if re.search(r"\b(?:NODE_TLS_REJECT_UNAUTHORIZED)\b[\s\"']*[:=]\s*[\"']?0\b", line):
            results.append(finding("TLS_VERIFICATION_DISABLED", "high", path, number,
                                   "Node.js TLS verification appears disabled.",
                                   "Restore certificate verification and configure trusted certificates."))
        if re.search(r"\b(?:DEBUG|CORS_ALLOW_ALL_ORIGINS)\b[\s\"']*[:=]\s*[\"']?(?:true|1)\b", line, re.I):
            results.append(finding("INSECURE_CONFIG_REVIEW", "medium", path, number,
                                   "Debug or unrestricted cross-origin configuration is enabled.",
                                   "Use production-safe settings and restrict trusted origins."))
        if re.search(r"\b(?:WTF_CSRF_ENABLED|CSRF_ENABLED|CSRF_PROTECT)\b[\s\"']*[:=]\s*[\"']?(?:false|0)\b", line, re.I) or re.search(r"@(?:[A-Za-z_][\w]*\.)*csrf_exempt\b", line):
            results.append(finding("CSRF_DISABLED_REVIEW", "medium", path, number,
                                   "CSRF protection appears disabled or exempted.",
                                   "Review state-changing requests and enforce CSRF or appropriate origin checks."))
        if suffix in JS_SUFFIXES:
            checks = [
                (r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*=", "DOM_HTML_SINK", "medium",
                 "Raw HTML rendering sink requires review.",
                 "Use textContent or framework escaping; sanitize necessary HTML."),
                (r"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(", "DYNAMIC_CODE_EXECUTION", "high",
                 "Dynamic JavaScript code execution is present.",
                 "Replace dynamic execution with explicit parsing and dispatch."),
                (r'''\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*["'][^"']*(?:token|secret|password)[^"']*["']''',
                 "BROWSER_CREDENTIAL_STORAGE", "medium", "Client-side credential storage requires review.",
                 "Prefer appropriate server-managed sessions and minimize browser-accessible secrets."),
                (r'''\borigin\s*:\s*["']\*["']''', "WILDCARD_CORS_REVIEW", "medium",
                 "Wildcard CORS origin appears in source.",
                 "Restrict origins to the application's requirements and review credential handling."),
            ]
            for pattern, rule, severity, message, recommendation in checks:
                if re.search(pattern, line, re.I):
                    results.append(finding(rule, severity, path, number, message, recommendation))
    return results


def dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def python_rules(text, path):
    results = []
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        return [finding("PYTHON_PARSE_INCOMPLETE", "medium", path, error.lineno or 1,
                        "Python file could not be parsed; AST coverage is incomplete.",
                        "Resolve the syntax error and rerun the scan.")]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted_name(node.func)
        kws = {k.arg: k.value for k in node.keywords if k.arg}
        def literal(key, value):
            return isinstance(kws.get(key), ast.Constant) and kws[key].value is value

        def add(rule, severity, msg, rec):
            results.append(finding(rule, severity, path, node.lineno, msg, rec))

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            add("DYNAMIC_CODE_EXECUTION", "high", "Dynamic Python code execution is present.",
                "Replace dynamic execution with explicit parsing and dispatch.")
        if name.startswith("subprocess.") and literal("shell", True):
            add("SHELL_EXECUTION_REVIEW", "high", "Subprocess enables shell interpretation.",
                "Use argument lists with shell=False and validate external inputs.")
        if name.endswith(".run") and literal("debug", True):
            add("DEBUG_SERVER_REVIEW", "medium", "Application run call enables debug mode.",
                "Disable debug mode in production.")
        if (name.startswith(("requests.", "httpx.")) and literal("verify", False)):
            add("TLS_VERIFICATION_DISABLED", "high", "HTTP client explicitly disables TLS verification.",
                "Enable certificate verification using a trusted CA.")
        if name.endswith((".execute", ".executemany")) and node.args:
            query = node.args[0]
            if isinstance(query, ast.JoinedStr) or (isinstance(query, ast.BinOp) and isinstance(query.op, (ast.Add, ast.Mod))):
                add("SQL_CONSTRUCTION_REVIEW", "medium", "SQL execution receives dynamically constructed text.",
                    "Use parameterized queries; review whether untrusted inputs reach the SQL text.")
        if name in {"hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.blake2b", "hashlib.blake2s"} and any(
            (isinstance(part, ast.Name) and "password" in part.id.lower()) or
            (isinstance(part, ast.Attribute) and "password" in part.attr.lower())
            for arg in node.args for part in ast.walk(arg)
        ):
            add("PASSWORD_HASH_REVIEW", "high", "Fast general-purpose hash is applied to a password-like value.",
                "Use a dedicated password hashing algorithm such as Argon2id or bcrypt with suitable parameters.")
        if name in {"pickle.loads", "pickle.load"}:
            add("UNSAFE_DESERIALIZATION_REVIEW", "medium", "Pickle deserialization requires trust-boundary review.",
                "Do not deserialize untrusted pickle data; prefer simple data formats.")
    return results


def scan_tree(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Source path must be an existing directory")
    findings, coverage = [], {"files_scanned": 0, "files_skipped": 0, "linked_directories_skipped": 0, "truncated": False}
    def walk_error(error):
        coverage["files_skipped"] += 1
        findings.append(finding("SOURCE_READ_INCOMPLETE", "high", ".", 0,
                                "A source directory could not be read.", "Review permissions and rerun."))
    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        eligible_dirs = [d for d in dirs if d not in SKIP_DIRS]
        coverage["linked_directories_skipped"] += sum((Path(directory) / d).is_symlink() for d in eligible_dirs)
        dirs[:] = sorted(d for d in eligible_dirs if not (Path(directory) / d).is_symlink())
        for filename in sorted(files):
            path = Path(directory) / filename
            env_file = filename == ".env" or filename.startswith(".env.")
            suffix = path.suffix.lower()
            relative = path.relative_to(root)
            public_location = any(part.lower() in {"public", "static", "www", "webroot"} for part in relative.parts[:-1])
            sensitive_filename = (filename == ".env" or filename.startswith(".env.") and not filename.endswith((".example", ".sample", ".template")) or
                                  suffix in {".bak", ".sql", ".pem", ".key", ".pfx", ".p12"})
            if public_location and sensitive_filename:
                findings.append(finding("PUBLIC_SENSITIVE_FILE_REVIEW", "high", relative.as_posix(), 0,
                                        "Potential sensitive file is under a conventional public asset directory.",
                                        "Verify deployed routing, remove sensitive artifacts, and rotate any exposed secrets."))
            if not env_file and suffix not in TEXT_SUFFIXES:
                continue
            if coverage["files_scanned"] + coverage["files_skipped"] >= MAX_FILES:
                coverage["truncated"] = True
                findings.append(finding("SCAN_LIMIT", "high", ".", 0,
                                        "File limit reached; scan is incomplete.", "Scan smaller source directories."))
                return findings, coverage
            rel = path.relative_to(root).as_posix()
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
                    coverage["files_skipped"] += 1
                    continue
                with path.open("rb") as stream:
                    data = stream.read(MAX_FILE_BYTES + 1)
                if len(data) > MAX_FILE_BYTES or b"\x00" in data:
                    coverage["files_skipped"] += 1
                    continue
                text = data.decode("utf-8")
            except (UnicodeError, OSError):
                coverage["files_skipped"] += 1
                continue
            coverage["files_scanned"] += 1
            findings.extend(line_rules(text, rel, suffix, env_file))
            if suffix == ".py":
                findings.extend(python_rules(text, rel))
    if coverage["files_scanned"] == 0:
        findings.append(finding("NO_SUPPORTED_FILES", "high", ".", 0,
                                "No supported source or configuration files were scanned.",
                                "Select the application source root and rerun."))
    if coverage["files_skipped"] or coverage["linked_directories_skipped"]:
        findings.append(finding("SOURCE_READ_INCOMPLETE", "high", ".", 0,
                                "One or more eligible files or linked directories were skipped (size, encoding, link or access).",
                                "Review skipped source files separately."))
    return findings, coverage
