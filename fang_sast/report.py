"""Report formatters for fang-sast: terminal, JSON and Markdown."""

from __future__ import annotations

import json

from .scanner import ScanResult

_SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
}

# ANSI colours, only used for the terminal report.
_COLORS = {
    "critical": "\033[1;31m",  # bold red
    "high": "\033[31m",       # red
    "medium": "\033[33m",     # yellow
    "low": "\033[36m",        # cyan
    "reset": "\033[0m",
    "bold": "\033[1m",
}


def _use_color() -> bool:
    import sys

    return sys.stdout.isatty()


def format_terminal(result: ScanResult, target: str) -> str:
    """Human-readable terminal report."""
    color = _use_color()
    lines: list[str] = []
    counts = result.counts_by_severity()
    total = len(result.findings)

    lines.append("")
    lines.append(f"fang-sast scan of {target}")
    lines.append(f"Files scanned: {result.files_scanned}  "
                 f"Files skipped: {result.files_skipped}  "
                 f"Findings: {total}")
    if total == 0:
        lines.append("")
        lines.append("No findings. Clean.")
        return "\n".join(lines) + "\n"

    summary = "  ".join(
        f"{sev}: {counts[sev]}" for sev in ("critical", "high", "medium", "low")
        if counts[sev]
    )
    lines.append(f"Severity: {summary}")
    lines.append("")

    for finding in result.findings:
        label = _SEVERITY_LABEL[finding.severity]
        if color:
            label = f"{_COLORS[finding.severity]}{label}{_COLORS['reset']}"
        lines.append(
            f"[{label}] {finding.rule_id}  {finding.title}  ({finding.cwe})"
        )
        lines.append(f"    {finding.file}:{finding.line}")
        lines.append(f"    evidence: {finding.evidence}")
        lines.append(f"    fix: {finding.fix}")
        lines.append("")

    return "\n".join(lines)


def format_json(result: ScanResult, target: str) -> str:
    """Machine-readable JSON report."""
    payload = {
        "tool": "fang-sast",
        "target": target,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "findings": len(result.findings),
        "counts_by_severity": result.counts_by_severity(),
        "results": [f.to_dict() for f in result.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_markdown(result: ScanResult, target: str) -> str:
    """Markdown report, suitable for a PR comment or a saved file."""
    counts = result.counts_by_severity()
    total = len(result.findings)
    lines: list[str] = [
        "# fang-sast report",
        "",
        f"**Target:** `{target}`",
        f"**Files scanned:** {result.files_scanned}  |  "
        f"**Files skipped:** {result.files_skipped}  |  "
        f"**Findings:** {total}",
        "",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"| {sev} | {counts[sev]} |")
    lines.append("")

    if total == 0:
        lines.append("No findings. Clean.")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    lines.append("| Severity | Rule | File | Line | Issue |")
    lines.append("|----------|------|------|------|-------|")
    for finding in result.findings:
        lines.append(
            f"| {finding.severity} | {finding.rule_id} | `{finding.file}` | "
            f"{finding.line} | {finding.title} |"
        )
    lines.append("")
    for finding in result.findings:
        lines.append(f"### {finding.rule_id} — {finding.title}")
        lines.append("")
        lines.append(f"- **Severity:** {finding.severity} ({finding.cwe})")
        lines.append(f"- **Location:** `{finding.file}:{finding.line}`")
        lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines.append(f"- **Fix:** {finding.fix}")
        lines.append("")
    return "\n".join(lines)


def render(result: ScanResult, target: str, fmt: str) -> str:
    if fmt == "json":
        return format_json(result, target)
    if fmt == "markdown":
        return format_markdown(result, target)
    return format_terminal(result, target)


__all__ = ["format_terminal", "format_json", "format_markdown", "render"]
