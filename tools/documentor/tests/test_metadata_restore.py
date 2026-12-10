import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from documentor import history, metadata, metadata_restore
from documentor.formats import DocumentError
from documentor.workspace import Workspace, digest

def document(revision, stamp, body, edition="1.0.0", title="Example"):
    return (f"# {title}\n\n| Document control | Value |\n| --- | --- |\n"
            f"| Internal document revision | rev.{revision} |\n"
            f"| External document version | {edition} |\n"
            f"| Last edited | {stamp} |\n\n## Purpose\n\n{body}\n").encode()

OLD = document(1, "2020-01-01T00:00:00Z", "Historical synthetic body.")
CURRENT = document(3, "2021-01-01T00:00:00Z", "Current synthetic body.", "2.0.0", "Current title")


class MetadataRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.target = self.root / "doc.md"
        self.target.write_bytes(CURRENT)
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)
        self.old_sha = history.save(self.ws, "doc.md", OLD)
        self.current_sha = digest(CURRENT)

    def restore(self, apply=False, plan=None, snapshot=None, expected=None):
        return metadata_restore.restore(self.ws, "doc.md", expected or self.current_sha,
                                        snapshot or self.old_sha, apply, plan)

    def test_restore_as_new_revision(self):
        preview = self.restore()
        self.assertEqual(preview["internal_revision"], "rev.4")
        self.assertEqual(self.target.read_bytes(), CURRENT)
        self.assertEqual(len(history.list_for(self.ws, "doc.md")), 1)
        result = self.restore(True, preview["plan_sha256"])
        raw = self.target.read_bytes()
        self.assertTrue(result["readback_verified"])
        self.assertEqual(result["revision"], digest(raw))
        self.assertEqual(result["snapshot_revision"], self.current_sha)
        self.assertEqual(result["restored_from_revision"], self.old_sha)
        self.assertIn(b"# Current title\n", raw)
        self.assertIn(b"| External document version | 2.0.0 |", raw)
        self.assertIn(b"| Internal document revision | rev.4 |", raw)
        self.assertIn(result["last_edited"].encode(), raw)
        self.assertTrue(raw.endswith(b"## Purpose\n\nHistorical synthetic body.\n"))
        self.assertTrue(metadata.evaluate(raw, CURRENT)["ok"])
        self.assertEqual(history.load(self.ws, "doc.md", self.current_sha), CURRENT)
        self.assertEqual(history.load(self.ws, "doc.md", self.old_sha), OLD)
        self.assertNotIn("Historical synthetic body", str(result))

    def test_identical_body_is_noop(self):
        same = document(1, "2020-01-01T00:00:00Z", "Current synthetic body.")
        sha = history.save(self.ws, "doc.md", same)
        preview = self.restore(snapshot=sha)
        self.assertFalse(preview["changed"])
        result = self.restore(True, preview["plan_sha256"], snapshot=sha)
        self.assertFalse(result["applied"])
        self.assertEqual(result["revision"], self.current_sha)
        self.assertEqual(self.target.read_bytes(), CURRENT)
        self.assertEqual(len(history.list_for(self.ws, "doc.md")), 2)

    def test_stale_plan_and_source(self):
        preview = self.restore()
        another = history.save(self.ws, "doc.md", document(2, "2020-06-01T00:00:00Z", "Other"))
        for snapshot, plan in ((self.old_sha, "0"*64), (another, preview["plan_sha256"])):
            with self.assertRaises(DocumentError):
                self.restore(True, plan, snapshot)
        self.target.write_bytes(CURRENT+b"Concurrent edit")
        with self.assertRaises(DocumentError):
            self.restore(True, preview["plan_sha256"])
        self.assertEqual(self.target.read_bytes(), CURRENT+b"Concurrent edit")

    def test_reject_invalid_or_nonhistorical_snapshot(self):
        for raw in (b"# Legacy\n\n## Body\n", document(3,"2020-01-01T00:00:00Z","Same number"),
                    document(4,"2020-01-01T00:00:00Z","Future revision"),
                    document(2,"2022-01-01T00:00:00Z","Later timestamp")):
            sha = history.save(self.ws, "doc.md", raw)
            with self.assertRaises(DocumentError):
                self.restore(snapshot=sha)
        other = history.save(self.ws, "other.md", b"Other document")
        with self.assertRaises(DocumentError):
            self.restore(snapshot=other)
        self.assertEqual(self.target.read_bytes(), CURRENT)

    def test_corrupt_snapshot_refusal(self):
        filename = history.filename("doc.md", self.old_sha)
        (self.root / history.DIRECTORY / filename).write_bytes(b"Corrupted")
        with self.assertRaises(DocumentError):
            self.restore()
        self.assertEqual(self.target.read_bytes(), CURRENT)

    def test_history_required(self):
        other = Workspace(self.tmp.name)
        try:
            with self.assertRaises(DocumentError):
                metadata_restore.restore(other, "doc.md", self.current_sha, self.old_sha)
        finally:
            other.close()

    def test_cli_contract(self):
        cmd = [sys.executable, "-B", "-m", "documentor", "--root", self.tmp.name, "--history",
               "metadata-restore", "doc.md", "--expected", self.current_sha, "--snapshot", self.old_sha]
        p = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        plan = json.loads(p.stdout)["plan_sha256"]
        p = subprocess.run(cmd+["--apply","--expected-plan",plan], capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["readback_verified"])
