"""Report-format tests: terminal, JSON and Markdown output."""

import json
import os
import tempfile
import unittest

from fang_sast.report import format_json, format_markdown, format_terminal
from fang_sast.scanner import scan_path

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")


class TestReports(unittest.TestCase):
    def setUp(self):
        self.result = scan_path(FIXTURES_DIR)
        self.clean = scan_path(os.path.join(FIXTURES_DIR, "clean.py"))

    def test_terminal_lists_findings(self):
        text = format_terminal(self.result, "fixtures")
        self.assertIn("FANG-101", text)
        self.assertIn("FANG-102", text)
        self.assertIn("vulnerable.py", text)
        self.assertIn("Findings: 44", text)
        self.assertIn("CRITICAL", text)

    def test_terminal_clean_report(self):
        text = format_terminal(self.clean, "clean.py")
        self.assertIn("No findings. Clean.", text)
        self.assertIn("Findings: 0", text)

    def test_json_is_valid_and_complete(self):
        text = format_json(self.result, "fixtures")
        payload = json.loads(text)
        self.assertEqual(payload["tool"], "fang-sast")
        self.assertEqual(payload["findings"], 44)
        self.assertEqual(payload["counts_by_severity"]["critical"], 2)
        self.assertEqual(len(payload["results"]), 44)
        first = payload["results"][0]
        for key in (
            "rule_id", "title", "severity", "category", "cwe",
            "file", "line", "evidence", "fix",
        ):
            self.assertIn(key, first)

    def test_json_clean_report(self):
        payload = json.loads(format_json(self.clean, "clean.py"))
        self.assertEqual(payload["findings"], 0)
        self.assertEqual(payload["results"], [])

    def test_markdown_has_table_and_details(self):
        text = format_markdown(self.result, "fixtures")
        self.assertIn("# fang-sast report", text)
        self.assertIn("| critical | 2 |", text)
        self.assertIn("FANG-101", text)
        self.assertIn("## Findings", text)
        self.assertIn("### FANG-102", text)
        self.assertIn("**Fix:**", text)

    def test_markdown_clean_report(self):
        text = format_markdown(self.clean, "clean.py")
        self.assertIn("No findings. Clean.", text)


if __name__ == "__main__":
    unittest.main()
