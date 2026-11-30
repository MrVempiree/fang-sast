"""CLI tests: flags, exit codes and output files."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES_DIR = os.path.join(REPO_ROOT, "tests", "fixtures")

ENV = dict(os.environ, PYTHONPATH=REPO_ROOT)


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "fang_sast", *args],
        capture_output=True, text=True, cwd=REPO_ROOT, env=ENV,
    )


class TestCLI(unittest.TestCase):
    def test_help_exits_zero(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("fang-sast", proc.stdout)
        self.assertIn("--fail-on", proc.stdout)

    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("fang-sast 0.1.0", proc.stdout)

    def test_list_rules(self):
        proc = run_cli("--list-rules")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("FANG-101", proc.stdout)
        self.assertIn("FANG-216", proc.stdout)
        self.assertIn("18 rules", proc.stdout)

    def test_clean_path_exits_zero(self):
        proc = run_cli(os.path.join(FIXTURES_DIR, "clean.py"))
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings. Clean.", proc.stdout)

    def test_vulnerable_path_exits_one(self):
        proc = run_cli(os.path.join(FIXTURES_DIR, "vulnerable.py"))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("FANG-101", proc.stdout)

    def test_fail_on_none_exits_zero(self):
        proc = run_cli(
            os.path.join(FIXTURES_DIR, "vulnerable.py"), "--fail-on", "none"
        )
        self.assertEqual(proc.returncode, 0)

    def test_fail_on_critical_with_only_high_exits_zero(self):
        # vulnerable.py has no critical findings, only high/medium.
        proc = run_cli(
            os.path.join(FIXTURES_DIR, "vulnerable.py"),
            "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 0)

    def test_fail_on_critical_with_critical_exits_one(self):
        proc = run_cli(
            os.path.join(FIXTURES_DIR, "vulnerable.js"),
            "--fail-on", "critical",
        )
        self.assertEqual(proc.returncode, 1)

    def test_missing_path_exits_two(self):
        proc = run_cli("/definitely/not/a/real/path")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("error", proc.stderr)

    def test_json_format_is_parseable(self):
        proc = run_cli(
            os.path.join(FIXTURES_DIR, "vulnerable.py"), "--format", "json"
        )
        self.assertEqual(proc.returncode, 1)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["findings"], 20)

    def test_markdown_format(self):
        proc = run_cli(
            os.path.join(FIXTURES_DIR, "vulnerable.py"),
            "--format", "markdown", "--fail-on", "none",
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("# fang-sast report", proc.stdout)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.json")
            proc = run_cli(
                os.path.join(FIXTURES_DIR, "vulnerable.py"),
                "--format", "json", "--output", out, "--fail-on", "none",
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, "")
            with open(out, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["findings"], 20)

    def test_exclude_flag(self):
        proc = run_cli(
            FIXTURES_DIR, "--exclude", "vulnerable.*", "--fail-on", "none"
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("Findings: 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
