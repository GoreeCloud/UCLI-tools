import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ucli.cli import main
from ucli.wiki import audit


class WikiAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "root"
        self.root.mkdir()
        (self.root / "wiki").mkdir()
        (self.root / "authority.md").write_text("# Authority", encoding="utf-8")
        self.doc = self.root / "wiki" / "index.md"
        self.doc.write_bytes(b"# Index\n[Authority](../authority.md)\n[External](https://example.invalid)\n")
        self.manifest = Path(self.temp.name) / "manifest.json"
        self.write_manifest()

    def write_manifest(self, name="wiki/index.md"):
        self.manifest.write_text(json.dumps({"schema_version": 1, "files": {name: hashlib.sha256(self.doc.read_bytes()).hexdigest()}}), encoding="utf-8")

    def test_clean(self):
        result = audit(self.root, self.manifest)
        self.assertTrue(result["ok"])
        self.assertEqual(result["files_verified"], 1)
        self.assertEqual(result["links_checked"], 1)
        self.assertEqual(result["links_skipped"], 1)

    def test_drift(self):
        self.doc.write_text("changed", encoding="utf-8")
        self.assertEqual(audit(self.root, self.manifest)["changed"], 1)
        self.assertFalse(audit(self.root, self.manifest)["ok"])

    def test_missing_and_unexpected(self):
        self.doc.unlink()
        (self.root / "wiki" / "unexpected.md").touch()
        result = audit(self.root, self.manifest)
        self.assertEqual((result["missing"], result["unexpected"]), (1, 1))
        self.assertFalse(result["ok"])

    def test_missing_link(self):
        (self.root / "authority.md").unlink()
        self.assertEqual(audit(self.root, self.manifest)["links_missing"], 1)

    def test_escape_link(self):
        self.doc.write_text("[unsafe](../../outside)", encoding="utf-8")
        self.write_manifest()
        self.assertEqual(audit(self.root, self.manifest)["links_invalid"], 1)

    def test_encoded_escape(self):
        self.doc.write_text("[unsafe](%2e%2e/%2e%2e/outside)", encoding="utf-8")
        self.write_manifest()
        self.assertFalse(audit(self.root, self.manifest)["ok"])

    def test_manifest_traversal(self):
        self.write_manifest("../outside.md")
        self.assertEqual(audit(self.root, self.manifest)["status"], "refused")

    def test_duplicate_keys(self):
        self.manifest.write_text('{"schema_version":1,"schema_version":1,"files":{}}', encoding="utf-8")
        self.assertEqual(audit(self.root, self.manifest)["status"], "refused")

    def test_invalid_schema_version(self):
        self.manifest.write_text('{"schema_version":true,"files":{}}', encoding="utf-8")
        self.assertFalse(audit(self.root, self.manifest)["ok"])

    def test_invalid_utf8(self):
        self.doc.write_bytes(b"\xff")
        self.write_manifest()
        self.assertEqual(audit(self.root, self.manifest)["invalid"], 1)

    def test_symlink(self):
        self.doc.unlink()
        try:
            self.doc.symlink_to(self.root / "authority.md")
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertFalse(audit(self.root, self.manifest)["ok"])

    def test_symlink_parent(self):
        self.doc.unlink()
        self.doc.parent.rmdir()
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        try:
            self.doc.parent.symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertFalse(audit(self.root, self.manifest)["ok"])

    def test_cli_exit_and_redaction(self):
        self.doc.write_text("private-content-marker", encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["wiki", "audit", str(self.root), str(self.manifest)]), 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        self.assertNotIn(str(self.root), out.getvalue())
        self.assertNotIn("private-content-marker", out.getvalue())
