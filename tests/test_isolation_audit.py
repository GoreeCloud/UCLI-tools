import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from ucli import isolation_audit
from ucli.cli import main


class IsolationAuditTests(unittest.TestCase):
    def archive(self, root, entries):
        path = Path(root) / "sample.zip"
        with zipfile.ZipFile(path, "w") as z:
            for name, data in entries:
                z.writestr(name, data)
        return str(path)

    def test_clean(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("config.env", "SERVER_URL=\n"), ("docs/readme.md", "Use your own server.")])
            r = isolation_audit.audit(path, "owner.example")
            self.assertTrue(r["ok"])
            self.assertEqual(r["scanned_text_files"], 2)
            self.assertFalse(r["security_verdict"])

    def test_findings_minimized(self):
        with tempfile.TemporaryDirectory() as root:
            secret_shape = "ghp_" + "x" * 36
            path = self.archive(root, [("hidden-name.env", "API_URL=https://private.owner.example\n" + secret_shape)])
            r = isolation_audit.audit(path, "OWNER.EXAMPLE")
            self.assertFalse(r["ok"])
            self.assertEqual([r[k] for k in ("owner_domain_files", "credential_shape_files", "network_default_files")], [1, 1, 1])
            output = json.dumps(r)
            for value in ("owner.example", secret_shape, "hidden-name", root):
                self.assertNotIn(value, output)

    def test_domain_boundary(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("readme", "notowner.example owner.example.other")])
            self.assertEqual(isolation_audit.audit(path, "owner.example")["owner_domain_files"], 0)

    def test_binary_and_large_are_incomplete(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("binary", b"\x00x"), ("large", b"x" * 10), ("text", "yes")])
            with patch.object(isolation_audit, "MAX_TEXT", 4):
                r = isolation_audit.audit(path, "owner.example")
            self.assertFalse(r["ok"])
            self.assertEqual(r["coverage"], "limited")
            self.assertEqual(r["binary_or_non_utf8_files"], 1)
            self.assertEqual(r["oversized_or_budget_files"], 1)

    def test_unsafe_metadata(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("../escape", "no")])
            r = isolation_audit.audit(path, "owner.example")
            self.assertFalse(r["ok"])
            self.assertEqual(r["coverage"], "rejected_metadata")

    def test_invalid_domain(self):
        with self.assertRaisesRegex(ValueError, "invalid non-secret domain"):
            isolation_audit.audit("not-read", "https://user:secret@host")

    def test_cli_exit_and_no_network(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.archive(root, [("text", "https://owner.example")])
            out = io.StringIO()
            with patch("socket.socket", side_effect=AssertionError("network")), contextlib.redirect_stdout(out):
                self.assertEqual(main(["file", "isolation-screen", path, "owner.example"]), 1)
            self.assertEqual(json.loads(out.getvalue())["owner_domain_files"], 1)


if __name__ == "__main__":
    unittest.main()
