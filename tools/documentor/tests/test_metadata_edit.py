import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from documentor import metadata_edit, metadata
from documentor.formats import DocumentError
from documentor.workspace import Workspace

SOURCE = b"""# Example

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 1.0.0 |
| Last edited | 2025-01-01T00:00:00Z |

## Body
Private synthetic text.
"""
EDIT = [{"old": "Private synthetic text.", "new": "New synthetic text."}]


class ControlledPatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "a.md"
        self.path.write_bytes(SOURCE)
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)
        self.sha = hashlib.sha256(SOURCE).hexdigest()

    def patch(self, edits=EDIT, apply=False, plan=None, sha=None):
        return metadata_edit.controlled_patch(self.ws, "a.md", sha or self.sha, edits, apply, plan)

    def test_preview_apply_snapshot_readback(self):
        preview = self.patch()
        self.assertTrue(preview["changed"])
        self.assertFalse(preview["applied"])
        self.assertEqual(self.path.read_bytes(), SOURCE)
        self.assertEqual(list(self.root.iterdir()), [self.path])
        applied = self.patch(apply=True, plan=preview["plan_sha256"])
        self.assertTrue(applied["applied"])
        self.assertTrue(applied["readback_verified"])
        self.assertEqual(applied["snapshot_revision"], self.sha)
        raw = self.path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), applied["revision"])
        self.assertIn(b"| Internal document revision | rev.2 |", raw)
        self.assertIn(b"| External document version | 1.0.0 |", raw)
        self.assertIn(b"New synthetic text.", raw)
        self.assertIn(applied["last_edited"].encode(), raw)
        self.assertEqual(metadata.evaluate(raw, SOURCE)["transition"], "advanced")
        self.assertEqual(self.ws.revisions("a.md")["snapshots"][0]["revision"], self.sha)
        self.assertNotIn("Private synthetic text", str(applied))

    def test_wrong_plan_and_changed_source(self):
        preview = self.patch()
        for edits, plan in ((EDIT, "0"*64), ([{"old":"Private synthetic text.", "new":"Different"}], preview["plan_sha256"])):
            with self.assertRaises(DocumentError):
                self.patch(edits, True, plan)
        self.assertEqual(self.path.read_bytes(), SOURCE)
        self.path.write_bytes(SOURCE + b"Concurrent edit")
        with self.assertRaises(DocumentError):
            self.patch(apply=True, plan=preview["plan_sha256"])
        self.assertEqual(self.path.read_bytes(), SOURCE + b"Concurrent edit")

    def test_noop(self):
        edits = [{"old":"Private synthetic text.", "new":"Private synthetic text."}]
        preview = self.patch(edits)
        self.assertFalse(preview["changed"])
        result = self.patch(edits, True, preview["plan_sha256"])
        self.assertFalse(result["applied"])
        self.assertEqual(result["revision"], self.sha)
        self.assertEqual(self.path.read_bytes(), SOURCE)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_without_history(self):
        other = Workspace(self.tmp.name)
        try:
            preview = metadata_edit.controlled_patch(other, "a.md", self.sha, EDIT)
            with self.assertRaises(DocumentError):
                metadata_edit.controlled_patch(other, "a.md", self.sha, EDIT, True, preview["plan_sha256"])
            self.assertEqual(self.path.read_bytes(), SOURCE)
        finally:
            other.close()

    def test_reject_header_edits_and_noncanonical(self):
        for edits in ([{"old":"rev.1","new":"rev.9"}], [{"old":"## Body","new":"Not a heading"}],
                      [{"old":"External document version","new":"edition"}]):
            with self.assertRaises(DocumentError):
                self.patch(edits)
        for raw in (SOURCE.replace(b"rev.1", b"1.2"), SOURCE.replace(b"\n", b"\r\n", 1),
                    SOURCE.replace(b"| Last edited |", b"| Internal revision | rev.1 |\n| Last edited |"),
                    SOURCE.replace(b"# Example", b"# Example\n\nIntro")):
            self.path.write_bytes(raw)
            with self.assertRaises(DocumentError):
                self.patch(sha=hashlib.sha256(raw).hexdigest())
            self.assertEqual(self.path.read_bytes(), raw)

    def test_same_second_refused(self):
        from unittest.mock import patch
        stamp = dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)
        class Fixed(dt.datetime):
            @classmethod
            def now(cls, tz=None):
                return stamp
        with patch.object(metadata_edit.dt, "datetime", Fixed):
            preview = self.patch()
            with self.assertRaises(DocumentError):
                self.patch(apply=True, plan=preview["plan_sha256"])
        self.assertEqual(self.path.read_bytes(), SOURCE)

    def test_cli_preview_and_apply(self):
        patch_file = self.root / "patch.json"
        patch_file.write_text(json.dumps(EDIT))
        cmd = [sys.executable, "-B", "-m", "documentor", "--root", self.tmp.name, "--history",
               "metadata-patch", "a.md", "--expected", self.sha, "--patch-file", str(patch_file)]
        preview = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(preview.returncode, 0, preview.stderr)
        plan_sha = json.loads(preview.stdout)["plan_sha256"]
        applied = subprocess.run(cmd + ["--apply", "--expected-plan", plan_sha], capture_output=True, text=True)
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertTrue(json.loads(applied.stdout)["readback_verified"])
