import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from ucli import files

class StableDigestTests(unittest.TestCase):
    def test_regular_and_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "file"
            for raw in (b"", b"fixture"):
                p.write_bytes(raw)
                self.assertEqual(files.digest(p)["sha256"], hashlib.sha256(raw).hexdigest())

    def test_changed_descriptor_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "file"
            p.write_bytes(b"fixture")
            actual = os.fstat
            calls = 0
            def changed(fd):
                nonlocal calls
                st = actual(fd)
                calls += 1
                if calls == 3:
                    values = {k: getattr(st, k) for k in ("st_dev", "st_ino", "st_mode",
                              "st_size", "st_mtime_ns", "st_ctime_ns")}
                    values["st_mtime_ns"] += 1
                    return SimpleNamespace(**values)
                return st
            with patch("ucli.files.os.fstat", side_effect=changed):
                with self.assertRaisesRegex(ValueError, "changed during hashing"):
                    files.digest(p)

    def test_reparse_refuses_before_open(self):
        with patch("ucli.files.regular", return_value=(Path("fixture"), SimpleNamespace(st_file_attributes=0x400))), patch("ucli.files.open_regular", side_effect=AssertionError("must not open")):
            with self.assertRaises(ValueError):
                files.digest("fixture")
