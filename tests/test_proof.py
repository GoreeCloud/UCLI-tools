import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import proof
from ucli.cli import main


class FileProofTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "private-filename"
        self.path.write_bytes(b"hello\r\n")
        self.sha = hashlib.sha256(self.path.read_bytes()).hexdigest()

    def test_match_and_mismatch(self):
        r = proof.verify_file(self.path, self.sha.upper())
        self.assertTrue(r["ok"])
        self.assertEqual(r["observed_sha256"], self.sha)
        self.assertEqual(r["bytes"], 7)
        self.assertEqual(r["status"], "match")
        for k in ("provenance_verified", "authorization_granted", "atomic_snapshot"):
            self.assertIs(r[k], False)
        r = proof.verify_file(self.path, "0" * 64)
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"], "mismatch")
        self.assertEqual(r["observed_sha256"], self.sha)
        self.assertNotIn(str(self.path), json.dumps(r))

    def test_invalid_digest_before_io(self):
        with patch("ucli.proof.regular", side_effect=AssertionError("read")):
            for bad in ("x"*64, "0"*63, "0"*65, "0"*64+"\n"):
                with self.assertRaisesRegex(ValueError, "64 hexadecimal"):
                    proof.verify_file(self.path, bad)

    def test_missing_directory_link(self):
        for path in (self.path.parent / "missing", self.path.parent):
            r = proof.verify_file(path, self.sha)
            self.assertFalse(r["ok"])
            self.assertIsNone(r["observed_sha256"])
        link = self.path.parent / "link"
        try:
            link.symlink_to(self.path)
        except (OSError, NotImplementedError):
            return
        self.assertEqual(proof.verify_file(link, self.sha)["status"], "unreadable-or-unsafe")

    def test_size_limit(self):
        with patch("ucli.proof.BYTE_LIMIT", 6):
            self.assertEqual(proof.verify_file(self.path, self.sha)["status"], "size-limit")

    def test_changed_metadata_refuses_digest(self):
        actual = os.fstat
        calls = 0
        def changed(fd):
            nonlocal calls
            st = actual(fd)
            calls += 1
            if calls == 3:
                from types import SimpleNamespace
                values = {k: getattr(st, k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")}
                values["st_mtime_ns"] += 1
                return SimpleNamespace(**values)
            return st
        with patch("ucli.proof.os.fstat", side_effect=changed):
            r = proof.verify_file(self.path, self.sha)
        self.assertEqual(r["status"], "changed")
        self.assertIsNone(r["observed_sha256"])

    def test_path_descriptor_timestamp_difference(self):
        from types import SimpleNamespace
        before = self.path.lstat()
        values = {k: getattr(before, k) for k in ("st_dev","st_ino","st_mode","st_size","st_mtime_ns","st_ctime_ns")}
        values["st_ctime_ns"] += 1
        with patch("ucli.proof.os.fstat", return_value=SimpleNamespace(**values)):
            self.assertTrue(proof.verify_file(self.path, self.sha)["ok"])

    def test_reparse_refused_before_open(self):
        from types import SimpleNamespace
        with patch("ucli.proof.regular", return_value=(self.path, SimpleNamespace(st_file_attributes=0x400))), patch("ucli.proof.open_regular", side_effect=AssertionError("must not open")):
            self.assertEqual(proof.verify_file(self.path, self.sha)["status"], "unreadable-or-unsafe")

    def test_cli_json_and_nonzero(self):
        for expected, code in ((self.sha, 0), ("0"*64, 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(main(["file","verify-hash",str(self.path),expected]), code)
            self.assertEqual(json.loads(out.getvalue())["ok"], code == 0)
            self.assertEqual(err.getvalue(), "")
