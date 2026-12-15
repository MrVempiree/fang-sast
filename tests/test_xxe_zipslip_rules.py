"""FANG-217 (XXE) and FANG-218 (archive path traversal) rule tests."""

import os
import tempfile
import unittest

from fang_sast.scanner import scan_file


def scan_snippet(code: str, suffix: str = ".py"):
    with tempfile.NamedTemporaryFile(
        "w", suffix=suffix, delete=False, encoding="utf-8"
    ) as handle:
        handle.write(code)
        path = handle.name
    try:
        return scan_file(path, os.path.basename(path))
    finally:
        os.unlink(path)


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestFang217Xxe(unittest.TestCase):
    def test_lxml_resolve_entities_true_flagged(self):
        code = "parser = etree.XMLParser(resolve_entities=True)\n"
        self.assertIn("FANG-217", rule_ids(scan_snippet(code)))

    def test_lxml_load_dtd_true_flagged(self):
        code = "parser = etree.XMLParser(load_dtd=True, no_network=True)\n"
        self.assertIn("FANG-217", rule_ids(scan_snippet(code)))

    def test_lxml_no_network_false_flagged(self):
        code = "parser = etree.XMLParser(no_network=False)\n"
        self.assertIn("FANG-217", rule_ids(scan_snippet(code)))

    def test_safe_lxml_parser_not_flagged(self):
        code = ("parser = etree.XMLParser(resolve_entities=False, "
                "load_dtd=False, no_network=True)\n")
        self.assertNotIn("FANG-217", rule_ids(scan_snippet(code)))

    def test_defusedxml_not_flagged(self):
        code = "from defusedxml import ElementTree as ET\nroot = ET.parse(f)\n"
        self.assertNotIn("FANG-217", rule_ids(scan_snippet(code)))


class TestFang218ArchiveTraversal(unittest.TestCase):
    def test_tarfile_extractall_no_filter_flagged(self):
        code = "with tarfile.open(path) as tar:\n    tar.extractall(dest)\n"
        self.assertIn("FANG-218", rule_ids(scan_snippet(code)))

    def test_zipfile_extractall_no_args_flagged(self):
        code = "zip_ref.extractall()\n"
        self.assertIn("FANG-218", rule_ids(scan_snippet(code)))

    def test_extractall_with_data_filter_not_flagged(self):
        code = "tar.extractall(dest, filter='data')\n"
        self.assertNotIn("FANG-218", rule_ids(scan_snippet(code)))


if __name__ == "__main__":
    unittest.main()
