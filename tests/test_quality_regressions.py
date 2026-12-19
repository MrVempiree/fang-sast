"""Quality regressions: oversized/binary files, explicit ignore file."""

import os
import tempfile
import unittest

from fang_sast import scanner
from fang_sast.scanner import MAX_FILE_BYTES, scan_path


class QualityRegressions(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def _write(self, name, data):
        path = os.path.join(self.root, name)
        mode = "wb" if isinstance(data, bytes) else "w"
        with open(path, mode) as handle:
            handle.write(data)
        return path

    def test_oversized_file_skipped_with_warning_not_scanned(self):
        self._write("big.py", "x = 1\n" * (MAX_FILE_BYTES // 6 + 10))
        self._write("small.py", "x = 1\n")
        result = scan_path(self.root)
        self.assertEqual(result.files_scanned, 1)
        self.assertEqual(result.files_skipped, 1)
        self.assertTrue(any("big.py" in w and "exceeds" in w
                            for w in result.warnings))

    def test_binary_file_with_source_extension_skipped(self):
        self._write("blob.py", b"\x7fELF\x00\x01\x02" + b"A" * 100)
        result = scan_path(self.root)
        self.assertEqual(result.files_scanned, 0)
        self.assertEqual(result.files_skipped, 1)
        self.assertTrue(any("binary" in w for w in result.warnings))

    def test_explicit_missing_ignore_file_is_an_error(self):
        self._write("a.py", "x = 1\n")
        result = scan_path(
            self.root,
            ignore_file=os.path.join(self.root, "nope.sastignore"))
        self.assertTrue(result.errors)
        self.assertIn("ignore file does not exist", result.errors[0])
        self.assertEqual(result.files_scanned, 0)

    def test_default_missing_ignore_file_is_fine(self):
        self._write("a.py", "x = 1\n")
        result = scan_path(self.root)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.files_scanned, 1)


if __name__ == "__main__":
    unittest.main()
