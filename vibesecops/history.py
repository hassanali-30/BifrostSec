"""Read a bounded portion of local Git history; never echo patch text."""
from pathlib import Path
import re
import subprocess
import tempfile

from .source import line_rules
from .report import Finding

MAX_PATCH_BYTES = 4 * 1024 * 1024
COMMIT_MARKER = re.compile(r"^VIBE-HISTORY-COMMIT ([0-9a-f]{40,64})$")
HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
SECRET_RULES = {"HARDCODED_SECRET_REVIEW", "PRIVATE_KEY_MATERIAL", "PUBLIC_SECRET_VARIABLE", "DATABASE_CREDENTIAL_REVIEW"}


def scan_history(root, max_commits=25):
    if type(max_commits) is not int or not 1 <= max_commits <= 100:
        raise ValueError("max_commits must be an integer from 1 to 100")
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("History path must be an existing Git repository root")
    command = ["git", "--no-pager", "-C", str(root)]
    try:
        result = subprocess.run(command + ["rev-parse", "--show-toplevel"], capture_output=True,
                                timeout=5, check=True, text=True)
        if Path(result.stdout.strip()).resolve() != root:
            raise ValueError("History path must be the Git repository root")
        with tempfile.TemporaryFile() as buffer:
            subprocess.run(command + ["log", f"--max-count={max_commits}", "--no-merges",
                                      "--format=VIBE-HISTORY-COMMIT %H", "--patch", "--unified=0",
                                      "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color", "HEAD", "--"],
                           stdout=buffer, stderr=subprocess.DEVNULL, timeout=20, check=True)
            buffer.seek(0)
            patch = buffer.read(MAX_PATCH_BYTES + 1)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError("Git history could not be read within the scan limits") from error
    truncated = len(patch) > MAX_PATCH_BYTES
    text = patch[:MAX_PATCH_BYTES].decode("utf-8", errors="replace")
    findings, commits = [], set()
    commit, path, line_number = None, None, None
    for line in text.splitlines():
        marker = COMMIT_MARKER.fullmatch(line)
        if marker:
            commit, path, line_number = marker.group(1), None, None
            commits.add(commit)
        elif line.startswith("diff --git "):
            path, line_number = None, None
        elif line.startswith("+++ ") and line_number is None:
            path = line[4:].removeprefix("b/") if line[4:] != "/dev/null" else None
        elif match := HUNK.match(line):
            line_number = int(match.group(1))
        elif line.startswith("+") and commit and path and line_number is not None:
            # Keep only redacted secret-related findings; report a commit reference, not the patch.
            suffix = Path(path).suffix.lower()
            env_file = Path(path).name == ".env" or Path(path).name.startswith(".env.")
            for item in line_rules(line[1:], f"git:{commit}:{path}", suffix, env_file):
                if item.rule in SECRET_RULES:
                    findings.append(Finding("HISTORY_SECRET_REVIEW", "high", item.location, line_number,
                                            "Potential secret in an added Git history line; value redacted.",
                                            "Verify and rotate real credentials; assess history cleanup and affected deployments."))
            line_number += 1
        elif line.startswith(" ") and line_number is not None:
            line_number += 1
    if truncated:
        findings.append(Finding("HISTORY_SCAN_LIMIT", "high", "git:HEAD", 0,
                                "History patch exceeded the review byte limit.",
                                "Review remaining history with a dedicated secret scanner."))
    return findings, {"commits_reviewed": len(commits), "max_commits": max_commits, "truncated": truncated,
                      "scope": "Added text lines in recent non-merge commits reachable from HEAD; not all refs."}
