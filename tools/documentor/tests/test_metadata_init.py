import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from documentor import metadata, metadata_init, metadata_edit
from documentor.formats import DocumentError
from documentor.workspace import Workspace

SOURCE = b"# Example\n\n## Purpose\n\nSynthetic text.\n"


class MetadataInitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.file = self.root / "doc.md"
        self.file.write_bytes(SOURCE)
        self.sha = hashlib.sha256(SOURCE).hexdigest()
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)

    def initialize(self, edition="1.0.0", apply=False, plan=None):
        return metadata_init.initialize(self.ws, "doc.md", self.sha, edition, apply, plan)

    def test_baseline(self):
        preview = self.initialize()
        self.assertEqual(preview["baseline"], "first_controlled_not_historical")
        self.assertEqual(self.file.read_bytes(), SOURCE)
        self.assertEqual(list(self.root.iterdir()), [self.file])
        result = self.initialize(apply=True, plan=preview["plan_sha256"])
        raw = self.file.read_bytes()
        self.assertTrue(result["readback_verified"])
        self.assertEqual(result["snapshot_revision"], self.sha)
        self.assertIn(b"| Internal document revision | rev.1 |", raw)
        self.assertIn(b"| External document version | 1.0.0 |", raw)
        self.assertIn(result["last_edited"].encode(), raw)
        self.assertTrue(raw.endswith(b"## Purpose\n\nSynthetic text.\n"))
        self.assertTrue(metadata.evaluate(raw)["ok"])
        preview_edit = metadata_edit.controlled_patch(self.ws, "doc.md", result["revision"],
                                                       [{"old":"Synthetic", "new":"Changed"}])
        self.assertEqual(preview_edit["internal_revision"], "rev.2")
        with self.assertRaises(DocumentError):
            metadata_init.initialize(self.ws, "doc.md", result["revision"], "1.0.0")

    def test_wrong_edition_plan_and_source(self):
        preview = self.initialize()
        with self.assertRaises(DocumentError):
            self.initialize("2.0.0", True, preview["plan_sha256"])
        with self.assertRaises(DocumentError):
            self.initialize(apply=True, plan="0"*64)
        self.assertEqual(self.file.read_bytes(), SOURCE)
        self.file.write_bytes(SOURCE + b"Changed")
        with self.assertRaises(DocumentError):
            self.initialize(apply=True, plan=preview["plan_sha256"])

    def test_refuse_legacy_or_ambiguous(self):
        for raw in (SOURCE.replace(b"\n", b"\r\n"), b"---\nversion: 1\n---\n"+SOURCE,
                    SOURCE.replace(b"## Purpose", b"Version: 1\n\n## Purpose"),
                    SOURCE+b"Last edited: yesterday\n", SOURCE+b"| Revision | 2 |\n",
                    SOURCE+b"Internal document version: 7\n", SOURCE+b"**Version**: 1\n"):
            self.file.write_bytes(raw)
            with self.assertRaises(DocumentError, msg=repr(raw)):
                metadata_init.initialize(self.ws, "doc.md", hashlib.sha256(raw).hexdigest(), "1.0.0")
            self.assertEqual(self.file.read_bytes(), raw)

    def test_explicit_edition(self):
        for edition in ("", "unknown", "1.0.0 |\n", "latest"):
            with self.assertRaises(DocumentError):
                self.initialize(edition)

    def test_history_required(self):
        preview = self.initialize()
        other = Workspace(self.tmp.name)
        try:
            with self.assertRaises(DocumentError):
                metadata_init.initialize(other, "doc.md", self.sha, "1.0.0", True, preview["plan_sha256"])
            self.assertEqual(self.file.read_bytes(), SOURCE)
        finally:
            other.close()

    def test_cli_contract(self):
        cmd = [sys.executable, "-B", "-m", "documentor", "--root", self.tmp.name, "--history",
               "metadata-init", "doc.md", "--expected", self.sha, "--edition", "1.0.0"]
        p = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        plan = json.loads(p.stdout)["plan_sha256"]
        p = subprocess.run(cmd + ["--apply", "--expected-plan", plan], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["readback_verified"])
