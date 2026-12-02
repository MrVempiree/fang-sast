"""fang-sast command-line interface.

Usage:
    fang-sast [PATH] [--format terminal|json|markdown] [--output FILE]
              [--fail-on critical|high|medium|low|none]
              [--ignore-file FILE] [--exclude GLOB ...]
              [--list-rules] [--version]

Exit codes: 0 = clean (or findings below the --fail-on threshold),
1 = findings at or above the threshold, 2 = usage / scan error.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .report import render
from .rules import SEVERITIES, list_rules
from .scanner import ScanResult, scan_path

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fang-sast",
        description="fang-sast: a zero-dependency static security scanner "
                    "(SAST-lite) for Python and JavaScript/TypeScript.",
        epilog="Exit codes: 0 clean, 1 findings at or above --fail-on, "
               "2 usage or scan error.",
    )
    parser.add_argument(
        "path", nargs="?", default=".",
        help="File or directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--format", dest="fmt", choices=("terminal", "json", "markdown"),
        default="terminal", help="Report format (default: terminal).",
    )
    parser.add_argument(
        "--output", "-o", metavar="FILE",
        help="Write the report to FILE instead of stdout.",
    )
    parser.add_argument(
        "--fail-on", choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Fail (exit 1) when a finding of this severity or higher is "
             "found (default: high). Use 'none' to never fail.",
    )
    parser.add_argument(
        "--ignore-file", metavar="FILE",
        help="Ignore-file with glob patterns, one per line "
             "(default: .sastignore in the scanned directory).",
    )
    parser.add_argument(
        "--exclude", metavar="GLOB", action="append", default=[],
        help="Extra glob pattern to exclude (repeatable).",
    )
    parser.add_argument(
        "--list-rules", action="store_true",
        help="Print the rule list and exit.",
    )
    parser.add_argument(
        "--version", action="version",
        version=f"fang-sast {__version__}",
    )
    return parser


def list_rules_text() -> str:
    lines = ["fang-sast rules:", ""]
    lines.append(f"{'ID':<10}{'Severity':<10}{'Category':<18}Title")
    lines.append("-" * 72)
    for rule in list_rules():
        lines.append(
            f"{rule.rule_id:<10}{rule.severity:<10}{rule.category:<18}{rule.title}"
        )
    lines.append("")
    lines.append(f"{len(list_rules())} rules.")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(list_rules_text(), end="")
        return EXIT_CLEAN

    result: ScanResult = scan_path(
        args.path,
        ignore_file=args.ignore_file,
        extra_excludes=args.exclude or None,
    )
    if result.errors:
        for error in result.errors:
            print(f"fang-sast: error: {error}", file=sys.stderr)
        return EXIT_ERROR
    for warning in result.warnings:
        print(f"fang-sast: warning: {warning}", file=sys.stderr)

    text = render(result, args.path, args.fmt)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(text)
        except OSError as exc:
            print(f"fang-sast: error: cannot write {args.output}: {exc}",
                  file=sys.stderr)
            return EXIT_ERROR
    else:
        print(text, end="")

    return EXIT_FINDINGS if result.fails_threshold(args.fail_on) else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
