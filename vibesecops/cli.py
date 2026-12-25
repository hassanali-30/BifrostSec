"""Command-line entry point."""
import argparse
import json
from pathlib import Path
import sys

from .checklist import checklist_report, validate_evidence
from .history import scan_history
from .report import LEVELS, json_report, sarif_report
from .source import scan_tree
from .web import scan_web


def main(argv=None):
    parser = argparse.ArgumentParser(prog="vibesecops")
    sub = parser.add_subparsers(dest="mode", required=True)
    source = sub.add_parser("source", help="Review supported source and configuration files offline")
    source.add_argument("directory")
    web = sub.add_parser("web", help="Review headers of one explicit loopback URL")
    web.add_argument("url")
    web.add_argument("--timeout", type=float, default=3)
    history = sub.add_parser("history", help="Review recent local Git history for redacted secret signals")
    history.add_argument("directory")
    history.add_argument("--max-commits", type=int, default=25)
    checklist = sub.add_parser("checklist", help="Assess the 27 application security controls")
    checklist.add_argument("directory")
    checklist.add_argument("--url", help="Optional explicit loopback URL for header checks")
    checklist.add_argument("--timeout", type=float, default=3)
    checklist.add_argument("--history", action="store_true", help="Include bounded local Git history review")
    checklist.add_argument("--max-commits", type=int, default=25)
    checklist.add_argument("--evidence", type=Path, help="JSON file of reviewer attestations")
    checklist.add_argument("--require-complete", action="store_true", help="Fail if any control remains unresolved")
    for cmd in (source, web, history, checklist):
        if cmd is not checklist:
            cmd.add_argument("--format", choices=("json", "sarif"), default="json")
        cmd.add_argument("--output", type=Path)
        cmd.add_argument("--fail-on", choices=(*LEVELS, "none"), default="high")
    args = parser.parse_args(argv)
    try:
        needs_attention = False
        if args.mode == "checklist":
            evidence = validate_evidence(json.loads(args.evidence.read_text(encoding="utf-8"))) if args.evidence else {}
            findings, source_coverage = scan_tree(args.directory)
            coverage = {"source": source_coverage, "web": None, "history": None}
            if args.url:
                web_findings, coverage["web"] = scan_web(args.url, args.timeout)
                findings.extend(web_findings)
            if args.history:
                history_findings, coverage["history"] = scan_history(args.directory, args.max_commits)
                findings.extend(history_findings)
            payload = checklist_report(findings, coverage, evidence)
            needs_attention = payload["summary"]["manual_fail"] > 0 or (args.require_complete and any(
                payload["summary"][state] > 0 for state in ("attention_required", "not_verified")))
        else:
            if args.mode == "source":
                findings, coverage = scan_tree(args.directory)
            elif args.mode == "web":
                findings, coverage = scan_web(args.url, args.timeout)
            else:
                findings, coverage = scan_history(args.directory, args.max_commits)
            payload = json_report(args.mode, findings, coverage) if args.format == "json" else sarif_report(findings)
        rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
        if args.output:
            # Refuse to overwrite any existing file, especially an audited source file.
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
        else:
            sys.stdout.write(rendered)
        threshold_reached = args.fail_on != "none" and any(LEVELS[f.severity] >= LEVELS[args.fail_on] for f in findings)
        return int(bool(needs_attention or threshold_reached))
    except (OSError, ValueError) as error:
        print(f"vibesecops: {error}", file=sys.stderr)
        return 2
