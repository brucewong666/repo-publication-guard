"""Command-line interface for repo-publication-guard."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from . import __version__
from .scanner import Report, scan_repository, to_sarif


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repo-publication-guard",
        description="Read-only checks before publishing a source repository.",
    )
    parser.add_argument("path", nargs="?", default=".", help="repository to scan (default: current directory)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="print a JSON report")
    output.add_argument("--sarif", action="store_true", help="print a SARIF 2.1.0 report")
    parser.add_argument("--strict", action="store_true", help="return 1 for warnings as well as errors")
    parser.add_argument("--allowlist", type=Path, help="JSON allowlist configuration")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _print_text(report: Report) -> None:
    print("repo-publication-guard 0.1.0")
    for finding in report.findings:
        line = f":{finding.line}" if finding.line is not None else ""
        print(f"{finding.severity.upper()} {finding.rule} ({finding.path}{line}): {finding.message}")
    summary = report.summary
    print(f"Summary: {summary['error']} error(s), {summary['warning']} warning(s), {summary['info']} info.")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = scan_repository(args.path, args.allowlist)
    if args.sarif:
        print(json.dumps(to_sarif(report), indent=2, sort_keys=True))
    elif args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        _print_text(report)
    summary = report.summary
    return 1 if summary["error"] or (args.strict and summary["warning"]) else 0


if __name__ == "__main__":
    sys.exit(main())
