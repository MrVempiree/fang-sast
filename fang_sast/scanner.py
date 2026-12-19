"""fang-sast scanner: walks a source tree, applies rules, returns findings.

Zero dependencies -- only the standard library. Files are read as text
(errors replaced) and checked line by line so every finding carries an
exact file and line number plus the offending line as evidence.
"""

from __future__ import annotations

import fnmatch
import logging
import os
import re
from dataclasses import dataclass, field

from . import rules as rules_mod
from .rules import Rule, SEVERITY_RANK

logger = logging.getLogger("fang_sast")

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

# Files larger than this are skipped with a warning: reading a huge
# minified bundle or generated file line-by-line wastes memory and can
# make regex rules pathologically slow. 2 MiB is far above any
# hand-written source file.
MAX_FILE_BYTES = 2 * 1024 * 1024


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
    # Non-fatal problems (e.g. a file that could not be read): the scan
    # continues, but the user is told instead of silently skipping it.
    warnings: list[str] = field(default_factory=list)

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


def scan_file(path: str, rel_path: str,
              errors: list[str] | None = None,
              warnings: list[str] | None = None) -> list[Finding]:
    findings, _scanned = _scan_file_detailed(path, rel_path, errors, warnings)
    return findings


def _scan_file_detailed(path: str, rel_path: str,
                        errors: list[str] | None = None,
                        warnings: list[str] | None = None,
                        ) -> tuple[list[Finding], bool]:
    """Scan one file, returning its findings (empty list if clean).

    A file that cannot be read is NOT silently skipped: a warning is
    logged and appended to ``warnings`` (and to ``errors`` when a list is
    passed, for callers that collect them) and scanning continues with
    the other files.
    """
    language = _language_for(path)
    if language is None:
        return [], False

    def _skip(message: str) -> tuple[list[Finding], bool]:
        logger.warning(message)
        if warnings is not None:
            warnings.append(message)
        if errors is not None:
            errors.append(message)
        return [], False

    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return _skip(f"cannot read {rel_path}: {exc}")
    if size > MAX_FILE_BYTES:
        return _skip(
            f"skipped {rel_path}: {size} bytes exceeds the "
            f"{MAX_FILE_BYTES}-byte scan limit")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        return _skip(f"cannot read {rel_path}: {exc}")
    if b"\x00" in raw[:8192]:
        return _skip(f"skipped {rel_path}: binary content, not source code")
    lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)

    findings: list[Finding] = []
    # Multi-line strings / block comments: lines fully inside them are
    # prose or examples, not code, and must not trigger rules.
    in_triple: str | None = None  # Python: the ''' / """ delimiter open
    in_block_comment = False  # JS/TS: inside a /* ... */ comment
    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\n")
        if language == "py":
            if in_triple is not None:
                in_triple = _triple_quote_state(line, in_triple)
                continue
        elif in_block_comment:
            in_block_comment = _block_comment_state(line, in_block_comment)
            continue
        findings.extend(_scan_line(line, language, rel_path, lineno))
        if language == "py":
            in_triple = _triple_quote_state(line, None)
        else:
            in_block_comment = _block_comment_state(line, False)
    return findings, True


def _triple_quote_state(line: str, current: str | None) -> str | None:
    """Track a Python triple-quoted string across lines.

    Returns the ``'''`` / ``\"\"\"`` delimiter still open at the end of
    *line* (``current`` is the delimiter open at its start, or ``None``).
    Single-line strings and ``#`` comments are honoured so a ``\"\"\"``
    inside either does not toggle the state; a line that opens and closes
    a triple-quoted string leaves the state unchanged.
    """
    i, n = 0, len(line)
    quote: str | None = None
    while i < n:
        if current is not None:
            end = line.find(current, i)
            if end == -1:
                return current
            current = None
            i = end + 3
            continue
        ch = line[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == "#":
            break
        if ch in ("'", '"'):
            if line.startswith(ch * 3, i):
                current = ch * 3
                i += 3
                continue
            quote = ch
            i += 1
            continue
        i += 1
    return current


def _block_comment_state(line: str, in_comment: bool) -> bool:
    """Track a JS/TS ``/* ... */`` block comment across lines."""
    i, n = 0, len(line)
    quote: str | None = None
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if in_comment:
            end = line.find("*/", i)
            if end == -1:
                return True
            in_comment = False
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if line.startswith("//", i):
            break
        if line.startswith("/*", i):
            in_comment = True
            i += 2
            continue
        i += 1
    return in_comment


def _string_spans(line: str, language: str) -> list[tuple[int, int]]:
    """Spans of string literals and comments on one line, as (start, end).

    ``end`` is exclusive and covers the closing quote. A trailing ``#``
    (Python) / ``//`` / ``/* ... */`` (JS) comment is a span to end of
    line. A span that opens but never closes runs to end of line (a
    multi-line string whose continuation lines are skipped separately).
    """
    spans: list[tuple[int, int]] = []
    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if language == "py" and ch == "#":
            spans.append((i, n))
            break
        if language == "js" and line.startswith("//", i):
            spans.append((i, n))
            break
        if language == "js" and line.startswith("/*", i):
            end = line.find("*/", i + 2)
            if end == -1:
                spans.append((i, n))
                break
            spans.append((i, end + 2))
            i = end + 2
            continue
        if ch in ("'", '"') or (language == "js" and ch == "`"):
            quote = ch
            if line.startswith(quote * 3, i):
                end = line.find(quote * 3, i + 3)
                if end == -1:
                    spans.append((i, n))
                    break
                spans.append((i, end + 3))
                i = end + 3
                continue
            j = i + 1
            while j < n:
                if line[j] == "\\":
                    j += 2
                    continue
                if line[j] == quote:
                    break
                j += 1
            spans.append((i, min(j + 1, n)))
            i = j + 1
            continue
        i += 1
    return spans


def _contained_in(start: int, end: int,
                  spans: list[tuple[int, int]]) -> bool:
    """True when the whole [start, end) range sits inside one span."""
    return any(s <= start and end <= e for s, e in spans)


def _search_outside_strings(pattern: "re.Pattern[str]", line: str,
                            spans: list[tuple[int, int]]):
    """First match of *pattern* that is not wholly inside a string literal
    or comment; ``None`` when every match is.

    A dangerous-looking call inside a string is data, not code -- a test
    passing ``"eval(userInput)"`` to the scanner, or a rule description
    mentioning ``eval()``, must not be flagged as a live ``eval()`` call.
    A match that merely *starts* inside a string but runs on into code
    still counts: in ``{"verify_signature": False}`` the key is a string
    by nature, but the ``: False`` disabling verification is code.
    """
    pos = 0
    while pos < len(line):
        match = pattern.search(line, pos)
        if match is None:
            return None
        if not _contained_in(match.start(), match.end(), spans):
            return match
        pos = max(match.end(), match.start() + 1)
    return None


# Inline suppression: ``# fang-sast: ignore`` silences every rule on that
# line; ``# fang-sast: ignore=FANG-204,FANG-208`` silences only those
# rules. ``//`` works the same for JS/TS. Use it for rule definitions and
# test data that *mention* a dangerous construct without using it.
_SUPPRESS_RE = re.compile(
    r"fang-sast:\s*ignore(?:\s*=\s*(?P<rules>[A-Za-z0-9\-, ]+))?")


def _suppression_for(line: str, spans: list[tuple[int, int]] | None = None) -> set[str] | None:
    """Rule ids suppressed on *line*, ``{"*"}`` for a blanket ignore,
    or ``None`` when the line carries no suppression marker."""
    match = _SUPPRESS_RE.search(line)
    if match is None:
        return None
    if spans is not None:
        # Marker must sit in a comment span, not inside a string literal:
        # eval(x); s = "fang-sast: ignore" must not silence the eval.
        in_comment = any(
            s <= match.start() < e and line[s:s + 2] in ("#", "//", "/*")
            or s <= match.start() < e and line[s] == "#"
            for s, e in spans)
        if not in_comment:
            return None
    if not match.group("rules"):
        return {"*"}
    return {rule.strip().upper() for rule in
            match.group("rules").split(",") if rule.strip()}


_SECRET_RULES = {"FANG-101", "FANG-102", "FANG-213"}


def _make_finding(rule: Rule, rel_path: str, lineno: int, line: str) -> Finding:
    # A secret scanner must not republish the secret into CI logs / reports.
    evidence = ("[redacted: secret-bearing line]" if rule.rule_id in _SECRET_RULES
                else line.strip()[:200])
    return Finding(
        rule_id=rule.rule_id,
        title=rule.title,
        severity=rule.severity,
        category=rule.category,
        cwe=rule.cwe,
        file=rel_path,
        line=lineno,
        evidence=evidence,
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

    spans = _string_spans(line, language)
    suppressed = _suppression_for(line, spans)
    if suppressed is not None and "*" in suppressed:
        return findings

    def _allowed(rule_id: str) -> bool:
        return suppressed is None or rule_id not in suppressed

    # String/comment spans: matches that start inside one are data, not
    # code (see _search_outside_strings). Secret rules are the exception:
    # a hardcoded secret IS the string's content, so FANG-102 keeps raw
    # matching, and FANG-101's match starts at the variable name (code),
    # which the same check keeps -- except inside an outer string, as in
    # test data like scan_snippet('api_key = "..."').
    # --- Regex rules -------------------------------------------------------
    for rule in rules_mod.RULES:
        if rule.rule_id in ("FANG-101", "FANG-102"):
            continue  # secret rules handled separately below
        if language not in rule.languages:
            continue
        if not _allowed(rule.rule_id):
            continue
        for pattern in rules_mod._COMPILED[rule.rule_id]:
            if _search_outside_strings(pattern, line, spans) is not None:
                findings.append(_make_finding(rule, rel_path, lineno, line))
                break  # one finding per rule per line

    # --- FANG-102: known secret formats ------------------------------------
    if _allowed("FANG-102"):
        for regex, label in rules_mod._KNOWN_SECRET_RES:
            if regex.search(line):
                rule = rules_mod.get_rule("FANG-102")
                assert rule is not None
                findings.append(_make_finding(rule, rel_path, lineno, line))
                break

    # --- FANG-101: hardcoded secret assignment -----------------------------
    if _allowed("FANG-101"):
        match = _search_outside_strings(rules_mod._SECRET_ASSIGN_RE, line, spans)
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
    if ignore_file is not None and not os.path.isfile(ignore_file):
        # An explicitly requested ignore file that does not exist is a
        # user error, not "no patterns": silently scanning everything
        # the user meant to exclude is the worst outcome.
        result.errors.append(f"ignore file does not exist: {ignore_file}")
        return result
    patterns = load_ignore_patterns(root if os.path.isdir(root) else os.path.dirname(root), ignore_file)
    if extra_excludes:
        patterns.extend(extra_excludes)

    if os.path.isfile(root):
        rel = os.path.basename(root)
        if _is_ignored(rel, patterns):
            result.files_skipped += 1
            return result
        if _language_for(root) is not None:
            findings, scanned = _scan_file_detailed(
                root, rel, warnings=result.warnings)
            result.findings.extend(findings)
            if scanned:
                result.files_scanned += 1
            else:
                result.files_skipped += 1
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
            findings, scanned = _scan_file_detailed(
                full, rel_path, warnings=result.warnings)
            result.findings.extend(findings)
            if scanned:
                result.files_scanned += 1
            else:
                result.files_skipped += 1

    result.findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.line)
    )
    return result


__all__ = [
    "Finding", "ScanResult", "scan_file", "scan_path",
    "load_ignore_patterns", "EXTENSION_LANGUAGE", "DEFAULT_EXCLUDES",
    "MAX_FILE_BYTES",
]
