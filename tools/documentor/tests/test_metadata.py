import datetime as dt
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from documentor import metadata
from documentor.formats import DocumentError
from documentor.workspace import Workspace

NOW = dt.datetime(2026, 12, 9, tzinfo=dt.timezone.utc)


def fixture(rev="rev.1", stamp="2026-12-08T12:00:00Z", body="Text", newline="\n"):
    return newline.join(["# Example", "", "| Document control | Value |", "| --- | --- |",
                         f"| Internal document revision | {rev} |", f"| Last edited | {stamp} |",
                         "", "## Body", body, ""]).encode()


class MetadataTests(unittest.TestCase):
    def evaluate(self, current, previous=None):
        return metadata.evaluate(current, previous, NOW)

    def test_valid_and_crlf(self):
        for nl in ("\n", "\r\n"):
            self.assertTrue(self.evaluate(fixture(newline=nl))["ok"])

    def test_invalid_time(self):
        for stamp in ("2026-02-30T00:00:00Z", "2026-12-08", "2026-12-08T00:00:00",
                      "2026-12-08T00:00:00+12:60", "2026-12-08T00:00:00+15:00",
                      "2026-12-08T00:00:00-00:00", "2026-12-10T00:00:00Z"):
            self.assertFalse(self.evaluate(fixture(stamp=stamp))["ok"], stamp)

    def test_invalid_revision(self):
        for value in ("rev.0", "unassigned", "rev.01", "rev.-1"):
            self.assertFalse(self.evaluate(fixture(rev=value))["ok"])

    def test_duplicate(self):
        raw = fixture().replace(b"| Last edited |", b"| Internal revision | rev.1 |\n| Last edited |")
        self.assertEqual(self.evaluate(raw)["fields"]["revision"], "duplicate")

    def test_fenced_and_body_examples_not_counted(self):
        raw = b"# Example\n\n" + b"\x60\x60\x60md\n" + fixture() + b"\x60\x60\x60\n"
        self.assertFalse(self.evaluate(raw)["ok"])
        self.assertFalse(self.evaluate(b"# Example\n## Body\n" + fixture())["ok"])

    def test_comment_and_disjoint_tables(self):
        self.assertFalse(self.evaluate(b"<!--\n" + fixture() + b"-->\n")["ok"])
        separated = fixture().replace(b"| Last edited |", b"\n| Document metadata | Details |\n| --- | --- |\n| Last edited |")
        self.assertEqual(self.evaluate(separated)["fields"]["revision"], "ambiguous_tables")

    def test_cli_contract(self):
        import json
        import subprocess
        import sys
        with tempfile.TemporaryDirectory() as root:
            raw = fixture(stamp="2025-01-01T00:00:00Z")
            Path(root, "example.md").write_bytes(raw)
            command = [sys.executable, "-B", "-m", "documentor", "--root", root,
                       "check-metadata", "example.md", "--expected"]
            result = subprocess.run(command + [hashlib.sha256(raw).hexdigest()], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)["ok"])
            result = subprocess.run(command + ["0" * 64], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(root, result.stderr)
            self.assertEqual(Path(root, "example.md").read_bytes(), raw)

    def test_noop_and_advance(self):
        old = fixture()
        self.assertEqual(self.evaluate(old, old)["transition"], "unchanged")
        new = fixture("rev.2", "2026-12-08T12:00:01Z", "Changed")
        self.assertEqual(self.evaluate(new, old)["transition"], "advanced")
        self.assertEqual(self.evaluate(fixture(body="Changed"), old)["transition"], "revision_not_incremented")
        self.assertEqual(self.evaluate(fixture("rev.2"), old)["transition"], "timestamp_not_advanced")
        self.assertEqual(self.evaluate(fixture("rev.3", "2026-12-08T12:00:01Z"), old)["transition"], "revision_not_incremented")

    def test_unqualified_legacy_scheme(self):
        old = fixture("1.2")
        self.assertTrue(self.evaluate(old)["ok"])
        self.assertEqual(self.evaluate(fixture("1.3", "2026-12-08T12:00:01Z"), old)["transition"], "unsupported_numbering_scheme")

    def test_scope_digest_and_privacy(self):
        with tempfile.TemporaryDirectory() as root:
            raw = fixture(body="PRIVATE_SYNTHETIC_TEXT")
            Path(root, "a.md").write_bytes(raw)
            os.symlink("a.md", Path(root, "link.md"))
            ws = Workspace(root)
            try:
                sha = hashlib.sha256(raw).hexdigest()
                report = metadata.check(ws, "a.md", sha)
                self.assertNotIn("PRIVATE_SYNTHETIC_TEXT", str(report))
                with self.assertRaises(DocumentError):
                    metadata.check(ws, "a.md", "0" * 64)
                with self.assertRaises(OSError):
                    metadata.check(ws, "link.md", sha)
                with self.assertRaises(DocumentError):
                    metadata.check(ws, "../a.md", sha)
                self.assertEqual(Path(root, "a.md").read_bytes(), raw)
            finally:
                ws.close()
