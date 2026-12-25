"""Command-line entry point."""
import argparse
import json
from pathlib import Path
import sys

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
    for cmd in (source, web):
        cmd.add_argument("--format", choices=("json", "sarif"), default="json")
        cmd.add_argument("--output", type=Path)
        cmd.add_argument("--fail-on", choices=(*LEVELS, "none"), default="high")
    args = parser.parse_args(argv)
    try:
        findings, coverage = scan_tree(args.directory) if args.mode == "source" else scan_web(args.url, args.timeout)
        payload = json_report(args.mode, findings, coverage) if args.format == "json" else sarif_report(findings)
        rendered = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
        if args.output:
            # Refuse to overwrite any existing file, especially an audited source file.
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(rendered)
        else:
            sys.stdout.write(rendered)
        return int(args.fail_on != "none" and any(LEVELS[f.severity] >= LEVELS[args.fail_on] for f in findings))
    except (OSError, ValueError) as error:
        print(f"vibesecops: {error}", file=sys.stderr)
        return 2
