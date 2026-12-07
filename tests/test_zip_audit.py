"""Synthetic archive metadata and user-facing exit/output tests."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from ucli import zip_audit
from ucli.cli import main


class ZipAuditTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "private-input.zip"

    def fixture(self, *entries, compression=zipfile.ZIP_STORED):
        with zipfile.ZipFile(self.path, "w", compression=compression) as archive:
            with warnings.catch_warnings():
                warnings.filterwarnings("ignore", message="Duplicate name:")
                for name, data in entries:
                    archive.writestr(name, data)
        return self.path

    def test_summary_never_reads_member_payload_or_shows_names(self):
        path = self.fixture(("family/", b""), ("family/private.txt", b"abc"))
        original = path.read_bytes()
        with patch.object(zipfile.ZipFile, "open", side_effect=AssertionError("payload opened")):
            result = zip_audit.audit(path)
        self.assertTrue(result["ok"])
        self.assertEqual((result["file_count"], result["directory_count"]), (1, 1))
        self.assertEqual(result["declared_bytes"], 3)
        self.assertFalse(result["payload_verified"])
        self.assertFalse(result["extraction_authorized"])
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(len(list(path.parent.iterdir())), 1)

    def test_unportable_paths_and_conflicts(self):
        path = self.fixture(("a.txt", b"x"), ("a.txt", b"y"),
                            ("A.txt", b"x"), ("a.txt/child", b"x"),
                            ("private/CON.txt", b"x"), ("private/name.", b"x"))
        self.assertEqual(zip_audit.audit(path)["findings"], [
            "duplicate-entry", "file-directory-conflict", "portable-name-collision", "unsafe-path"])
        path = self.fixture(("Folder/a", b"x"), ("folder/b", b"x"),
                            ("alpha/b", b"x"), ("alpha/", b""))
        self.assertEqual(zip_audit.audit(path)["findings"], ["portable-name-collision"])

    def test_unsafe_path_components(self):
        for value in ("", "/root", "a//b", "a/../b", "a/./b", "z:relative",
                      "a\\b", "a\x00b", "a/COM¹", "a/na\u202eme", "a/／b", "a/ ", "a/" * 17 + "b"):
            with self.subTest(value=repr(value)):
                self.assertIsNone(zip_audit._parts(value))
        self.assertIsNotNone(zip_audit._parts("épreuve/文.txt"))

    def test_symlink_and_excessive_ratio(self):
        link = zipfile.ZipInfo("alias")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.fixture((link, b"harmless"))
        self.assertEqual(zip_audit.audit(self.path)["findings"], ["unsupported-file-type"])
        self.fixture(("repeat.txt", b"A" * 250_000), compression=zipfile.ZIP_DEFLATED)
        self.assertEqual(zip_audit.audit(self.path)["findings"], ["compression-ratio-limit"])

    def test_limit_is_explicit_and_metadata_not_partial(self):
        self.fixture(("one", b"a"), ("two", b"b"))
        with patch.object(zip_audit, "MAX_MEMBERS", 1):
            result = zip_audit.audit(self.path)
        self.assertEqual(result["member_count"], 2)
        self.assertIsNone(result["declared_bytes"])
        self.assertEqual(result["findings"], ["member-limit"])
        with patch.object(zip_audit, "MAX_MEMBER_BYTES", 0), patch.object(zip_audit, "MAX_LOGICAL_BYTES", 1):
            self.assertEqual(zip_audit.audit(self.path)["findings"], ["member-size-limit", "total-size-limit"])
        with patch.object(zip_audit, "MAX_INPUT", 2):
            with self.assertRaisesRegex(ValueError, "8 MiB"):
                zip_audit.audit(self.path)

    def test_timestamp_change_fails_closed(self):
        self.fixture(("entry", b"a"))
        from types import SimpleNamespace
        before = os.stat(self.path)
        after = SimpleNamespace(st_size=before.st_size, st_mtime_ns=before.st_mtime_ns,
                                st_ctime_ns=before.st_ctime_ns + 1)
        with patch.object(zip_audit.os, "fstat", side_effect=[before, before, after]):
            with self.assertRaisesRegex(ValueError, "changed"):
                zip_audit.audit(self.path)

    def test_cli_refusal_and_invalid_input_never_echo_paths(self):
        self.fixture(("NUL.txt", b"a"))
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["file", "zip-audit", str(self.path)]), 1)
        data = json.loads(out.getvalue())
        self.assertEqual(data["findings"], ["unsafe-path"])
        self.assertNotIn("NUL.txt", out.getvalue())
        self.assertEqual(err.getvalue(), "")
        self.path.write_bytes(b"not a zip")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(main(["file", "zip-audit", str(self.path)]), 1)
        self.assertFalse(out.getvalue())
        self.assertIn("invalid or unsupported ZIP", err.getvalue())
        self.assertNotIn(str(self.path), err.getvalue())
        with self.assertRaisesRegex(ValueError, "unavailable"):
            zip_audit.audit(self.path.with_name("absent-private-input.zip"))

    @unittest.skipUnless(hasattr(os, "symlink"), "link unavailable")
    def test_link_is_not_followed(self):
        self.fixture(("entry", b"a"))
        alias = self.path.with_name("alias.zip")
        try:
            alias.symlink_to(self.path)
        except OSError:
            self.skipTest("link creation unavailable")
        with self.assertRaisesRegex(ValueError, "regular file"):
            zip_audit.audit(alias)
