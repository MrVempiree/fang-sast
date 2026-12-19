"""Scanner-level tests: directory walks, .sastignore, thresholds."""

import os
import tempfile
import unittest

from fang_sast.rules import list_rules
from fang_sast.scanner import load_ignore_patterns, scan_path

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


class TestScanPath(unittest.TestCase):
    def test_scan_fixtures_directory(self):
        result = scan_path(FIXTURES_DIR)
        # vulnerable.py (20) + vulnerable.js (22); clean files add nothing.
        self.assertEqual(len(result.findings), 44)
        self.assertEqual(result.files_scanned, 4)
        self.assertEqual(result.files_skipped, 0)

    def test_scan_single_file(self):
        path = os.path.join(FIXTURES_DIR, "vulnerable.py")
        result = scan_path(path)
        self.assertEqual(len(result.findings), 20)
        self.assertEqual(result.files_scanned, 1)

    def test_scan_missing_path_reports_error(self):
        result = scan_path("/definitely/not/a/real/path")
        self.assertEqual(result.findings, [])
        self.assertEqual(len(result.errors), 1)

    def test_unsupported_extension_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "notes.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write('os.system("rm -rf /")\n')
            result = scan_path(tmp)
            self.assertEqual(result.files_scanned, 0)
            self.assertEqual(result.findings, [])

    def test_default_excludes_skip_node_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_dir = os.path.join(tmp, "node_modules", "evil")
            os.makedirs(bad_dir)
            with open(os.path.join(bad_dir, "index.js"), "w") as handle:
                handle.write("eval(userInput);\n")
            good = os.path.join(tmp, "app.js")
            with open(good, "w") as handle:
                handle.write("const x = 1;\n")
            result = scan_path(tmp)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.findings, [])

    def test_sastignore_excludes_matching_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "legacy.py")
            with open(bad, "w") as handle:
                handle.write('os.system("ls")\n')
            good = os.path.join(tmp, "app.py")
            with open(good, "w") as handle:
                handle.write('os.system("ls")\n')
            with open(os.path.join(tmp, ".sastignore"), "w") as handle:
                handle.write("# ignore legacy code\nlegacy.py\n")
            result = scan_path(tmp)
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(len(result.findings), 1)
            self.assertEqual(result.findings[0].file, "app.py")
            self.assertEqual(result.files_skipped, 1)

    def test_sastignore_glob_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "vendor"))
            with open(os.path.join(tmp, "vendor", "old.py"), "w") as handle:
                handle.write('os.system("ls")\n')
            result = scan_path(tmp)
            # No ignore file: vendor/ is scanned (only default dirs excluded).
            self.assertEqual(len(result.findings), 1)
            with open(os.path.join(tmp, ".sastignore"), "w") as handle:
                handle.write("vendor/*\n")
            result = scan_path(tmp)
            self.assertEqual(result.findings, [])

    def test_load_ignore_patterns_missing_file(self):
        self.assertEqual(load_ignore_patterns("/nonexistent/dir"), [])


class TestScanResult(unittest.TestCase):
    def test_counts_by_severity(self):
        result = scan_path(FIXTURES_DIR)
        counts = result.counts_by_severity()
        self.assertEqual(counts["critical"], 2)  # two FANG-102 in vulnerable.js
        self.assertEqual(sum(counts.values()), 44)

    def test_worst_severity(self):
        result = scan_path(FIXTURES_DIR)
        self.assertEqual(result.worst_severity(), "critical")

    def test_fails_threshold(self):
        result = scan_path(FIXTURES_DIR)
        self.assertTrue(result.fails_threshold("critical"))
        self.assertTrue(result.fails_threshold("high"))
        self.assertTrue(result.fails_threshold("medium"))
        self.assertTrue(result.fails_threshold("low"))
        self.assertFalse(result.fails_threshold("none"))

    def test_clean_result_never_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "app.py"), "w") as handle:
                handle.write("print('hello')\n")
            result = scan_path(tmp)
            self.assertEqual(result.findings, [])
            self.assertIsNone(result.worst_severity())
            self.assertFalse(result.fails_threshold("low"))

    def test_findings_sorted_by_severity_then_location(self):
        result = scan_path(FIXTURES_DIR)
        severities = [f.severity for f in result.findings]
        rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        ranks = [rank[s] for s in severities]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_rule_registry_is_complete(self):
        rules = list_rules()
        self.assertEqual(len(rules), 20)
        ids = {r.rule_id for r in rules}
        self.assertEqual(len(ids), 20)  # no duplicate IDs
        for rule in rules:
            self.assertIn(rule.severity, ("critical", "high", "medium", "low"))
            self.assertTrue(rule.fix)
            self.assertTrue(rule.cwe.startswith("CWE-"))

    def test_unreadable_file_warns_and_scan_continues(self):
        """An unreadable file is reported as a warning, not silently
        skipped and not fatal to the rest of the scan."""
        from fang_sast.scanner import scan_file

        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.py")
            # Dangling symlink: os.walk lists it as a file, open() fails.
            os.symlink(os.path.join(tmp, "missing.py"), bad)
            good = os.path.join(tmp, "good.py")
            with open(good, "w", encoding="utf-8") as handle:
                handle.write('os.system("ls")\n')
            result = scan_path(tmp)
            self.assertEqual(len(result.findings), 1)
            # Only the readable file counts as scanned; the unreadable
            # one is skipped (with the warning asserted below).
            self.assertEqual(result.files_scanned, 1)
            self.assertEqual(result.files_skipped, 1)
            self.assertEqual(result.errors, [])
            self.assertEqual(len(result.warnings), 1)
            self.assertIn("bad.py", result.warnings[0])
            # Direct call: the warning list is filled, findings are empty.
            warnings: list[str] = []
            self.assertEqual(scan_file(bad, "bad.py", warnings=warnings), [])
            self.assertEqual(len(warnings), 1)


if __name__ == "__main__":
    unittest.main()
