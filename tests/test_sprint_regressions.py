import os, tempfile, unittest
from fang_sast.scanner import _scan_line, scan_path

class TestSprintRegressions(unittest.TestCase):
    def test_secret_evidence_is_redacted(self):
        findings = _scan_line('api_key = "A9f8K2mQ7xP4wR1tY6vB3nH8sD5jF2kL"', "py", "a.py", 1)
        self.assertTrue(findings)
        self.assertNotIn("A9f8K2mQ", findings[0].evidence)
    def test_suppression_marker_inside_string_does_not_silence(self):
        findings = _scan_line('eval(x); const s = "fang-sast: ignore";', "js", "a.js", 1)
        self.assertTrue(any(f.rule_id == "FANG-204" for f in findings))
    def test_suppression_marker_in_comment_still_works(self):
        self.assertEqual(_scan_line("eval(x) // fang-sast: ignore", "js", "a.js", 1), [])
    def test_single_file_scan_honours_exclude(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.py"); open(p, "w").write("eval(x)\n")
            result = scan_path(p, extra_excludes=["a.py"])
            self.assertEqual(result.findings, [])
            self.assertEqual(result.files_skipped, 1)
if __name__ == "__main__":
    unittest.main()
