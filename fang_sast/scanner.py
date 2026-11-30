"""fang-sast scanner: walks a source tree, applies rules, returns findings.

Zero dependencies -- only the standard library. Files are read as text
(errors replaced) and checked line by line so every finding carries an
exact file and line number plus the offending line as evidence.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field

from . import rules as rules_mod
from .rules import Rule, SEVERITY_RANK

# Extensions scanned, and which language each maps to.
EXTENSION_LANGUAGE = {
    ".py": "py",
    ".js": "js",
    ".jsx": "js",
    ".ts": "js",
    ".tsx": "js",
    ".mjs": "js",
    ".cjs": "js",
}

# Directories never scanned, even without a .sastignore file.
DEFAULT_EXCLUDES = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "env",
    "node_modules", ".tox", ".mypy_cache", ".pytest_cache", "dist",
    "build", ".next", ".nuxt", "coverage", ".idea", ".vscode",
}

DEFAULT_IGNORE_FILE = ".sastignore"


@dataclass
class Finding:
    """One rule hit."""

    rule_id: str
    title: str
    severity: str  # critical | high | medium | low
    category: str
    cwe: str
    file: str
    line: int
    evidence: str
    fix: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "cwe": self.cwe,
            "file": self.file,
            "line": self.line,
            "evidence": self.evidence,
            "fix": self.fix,
        }


@dataclass
class ScanResult:
    """Everything a scan produced."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def worst_severity(self) -> str | None:
        worst: str | None = None
        for finding in self.findings:
            if worst is None or SEVERITY_RANK[finding.severity] > SEVERITY_RANK[worst]:
                worst = finding.severity
        return worst

    def fails_threshold(self, fail_on: str) -> bool:
        """True when any finding is at or above the --fail-on severity."""
        if fail_on == "none":
            return False
        threshold = SEVERITY_RANK[fail_on]
        return any(SEVERITY_RANK[f.severity] >= threshold for f in self.findings)


def load_ignore_patterns(root: str, ignore_file: str | None = None) -> list[str]:
    """Read .sastignore-style patterns (one glob per line, # = comment)."""
    path = ignore_file or os.path.join(root, DEFAULT_IGNORE_FILE)
    patterns: list[str] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line)
    except OSError:
        pass  # No ignore file is fine.
    return patterns


def _is_ignored(rel_path: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        if fnmatch.fnmatch(rel_path, pattern):
            return True
        # A bare directory pattern like "tests/" or "vendor" should match
        # everything under it.
        if fnmatch.fnmatch(rel_path, pattern.rstrip("/") + "/*"):
            return True
        if fnmatch.fnmatch(os.path.basename(rel_path), pattern):
            return True
    return False


def _language_for(path: str) -> str | None:
    return EXTENSION_LANGUAGE.get(os.path.splitext(path)[1].lower())


def scan_file(path: str, rel_path: str) -> list[Finding]:
    """Scan one file, returning its findings (empty list if clean)."""
    language = _language_for(path)
    if language is None:
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError as exc:
        return []

    findings: list[Finding] = []
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\n")
        findings.extend(_scan_line(line, language, rel_path, lineno))
    return findings


def _make_finding(rule: Rule, rel_path: str, lineno: int, line: str) -> Finding:
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        cwe=rule.cwe,
        file=rel_path,
        line=lineno,
        evidence=line.strip()[:200],
        fix=rule.fix,
    )


def _scan_line(line: str, language: str, rel_path: str, lineno: int) -> list[Finding]:
    findings: list[Finding] = []
    stripped = line.strip()
    if not stripped:
        return findings
    if language == "py" and stripped.startswith("#"):
        # Pure comment lines never trigger a rule.
        return findings
    if language == "js" and (stripped.startswith("//") or stripped.startswith("*")):
        return findings

    # --- Regex rules -------------------------------------------------------
    for rule in rules_mod.RULES:
        if rule.rule_id in ("FANG-101", "FANG-102"):
            continue  # secret rules handled separately below
        if language not in rule.languages:
            continue
        for pattern in rules_mod._COMPILED[rule.rule_id]:
            if pattern.search(line):
                findings.append(_make_finding(rule, rel_path, lineno, line))
                break  # one finding per rule per line

    # --- FANG-102: known secret formats ------------------------------------
    for regex, label in rules_mod._KNOWN_SECRET_RES:
        if regex.search(line):
            rule = rules_mod.get_rule("FANG-102")
            assert rule is not None
            findings.append(_make_finding(rule, rel_path, lineno, line))
            break

    # --- FANG-101: hardcoded secret assignment -----------------------------
    match = rules_mod._SECRET_ASSIGN_RE.search(line)
    if match:
        name = match.group("name").lower()
        value = match.group("value")
        if name not in rules_mod._SECRET_ASSIGN_EXCLUDE and rules_mod.looks_like_secret(value):
            rule = rules_mod.get_rule("FANG-101")
            assert rule is not None
            findings.append(_make_finding(rule, rel_path, lineno, line))
    return findings


def scan_path(
    root: str,
    ignore_file: str | None = None,
    extra_excludes: list[str] | None = None,
) -> ScanResult:
    """Recursively scan *root* (a file or a directory)."""
    result = ScanResult()
    root = os.path.abspath(root)
    patterns = load_ignore_patterns(root if os.path.isdir(root) else os.path.dirname(root), ignore_file)
    if extra_excludes:
        patterns.extend(extra_excludes)

    if os.path.isfile(root):
        rel = os.path.basename(root)
        if _language_for(root) is not None:
            result.findings.extend(scan_file(root, rel))
            result.files_scanned += 1
        return result

    if not os.path.isdir(root):
        result.errors.append(f"Path does not exist: {root}")
        return result

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune default-excluded directories in place.
        dirnames[:] = [d for d in dirnames if d not in DEFAULT_EXCLUDES]
        for filename in sorted(filenames):
            full = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full, root)
            if _language_for(full) is None:
                continue
            if _is_ignored(rel_path, patterns):
                result.files_skipped += 1
                continue
            result.findings.extend(scan_file(full, rel_path))
            result.files_scanned += 1

    result.findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line)
    )
    return result


__all__ = [
    "Finding", "ScanResult", "scan_file", "scan_path",
    "load_ignore_patterns", "EXTENSION_LANGUAGE", "DEFAULT_EXCLUDES",
]
