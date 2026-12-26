import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import metadata, metadata_create, metadata_edit
from documentor.formats import DocumentError
from documentor.workspace import Workspace

SOURCE = "# Example\n\n## Purpose\n\nPrivate synthetic content.\n"


class MetadataCreateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ws = Workspace(self.tmp.name)
        self.addCleanup(self.ws.close)
        self.target = self.root / "new.md"

    def create(self, text=SOURCE, edition="1.0.0", apply=False, plan=None, path="new.md"):
        return metadata_create.create(self.ws, path, text, edition, apply, plan)

    def test_preview_and_create(self):
        preview = self.create()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertFalse(preview["applied"])
        self.assertEqual(preview["source_sha256"], hashlib.sha256(SOURCE.encode()).hexdigest())
        result = self.create(apply=True, plan=preview["plan_sha256"])
        self.assertTrue(result["readback_verified"])
        raw = self.target.read_bytes()
        self.assertEqual(result["revision"], hashlib.sha256(raw).hexdigest())
        self.assertIn(b"| Internal document revision | rev.1 |", raw)
        self.assertIn(b"| External document version | 1.0.0 |", raw)
        self.assertIn(result["last_edited"].encode(), raw)
        self.assertTrue(raw.endswith(b"## Purpose\n\nPrivate synthetic content.\n"))
        self.assertTrue(metadata.evaluate(raw)["ok"])
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("Private synthetic content", str(result))
        next_edit = metadata_edit.controlled_patch(self.ws, "new.md", result["revision"],
                                                   [{"old":"Private synthetic", "new":"Updated synthetic"}])
        self.assertEqual(next_edit["internal_revision"], "rev.2")

    def test_wrong_plan_or_changed_intent(self):
        preview = self.create()
        for text, edition, path, plan in (
                (SOURCE+"Changed", "1.0.0", "new.md", preview["plan_sha256"]),
                (SOURCE, "2.0.0", "new.md", preview["plan_sha256"]),
                (SOURCE, "1.0.0", "other.md", preview["plan_sha256"]),
                (SOURCE, "1.0.0", "new.md", "0"*64)):
            with self.assertRaises(DocumentError):
                self.create(text, edition, True, plan, path)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_and_dangling_symlink(self):
        preview = self.create()
        self.target.write_bytes(b"Existing content")
        with self.assertRaises(DocumentError):
            self.create(apply=True, plan=preview["plan_sha256"])
        self.assertEqual(self.target.read_bytes(), b"Existing content")
        self.target.unlink()
        self.target.symlink_to("missing.md")
        with self.assertRaises(DocumentError):
            self.create()
        self.assertTrue(self.target.is_symlink())
        self.assertFalse((self.root/"missing.md").exists())

    def test_atomic_race_refuses_overwrite(self):
        preview = self.create()
        original = self.ws.write
        def race(fd, name, data, replace=False):
            self.assertFalse(replace)
            self.target.write_bytes(b"Concurrent creator")
            original(fd, name, data, replace=replace)
        with patch.object(self.ws, "write", race):
            with self.assertRaises(FileExistsError):
                self.create(apply=True, plan=preview["plan_sha256"])
        self.assertEqual(self.target.read_bytes(), b"Concurrent creator")
        self.assertEqual(list(self.root.iterdir()), [self.target])

    def test_refuse_unsupported_inputs(self):
        for text, edition, path in (
                (SOURCE, "invalid", "new.md"), (SOURCE, "1.0.0", "new.txt"),
                (SOURCE, "1.0.0", "../new.md"), (SOURCE.replace("\n", "\r\n"), "1.0.0", "new.md"),
                (SOURCE+"Last edited: yesterday\n", "1.0.0", "new.md"),
                (SOURCE+"x"*(512*1024), "1.0.0", "new.md")):
            with self.assertRaises(DocumentError):
                self.create(text, edition, path=path)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cli_contract(self):
        source = self.root / "source.md"
        source.write_text(SOURCE)
        command = [sys.executable, "-B", "-m", "documentor", "--root", self.tmp.name,
                   "metadata-create", "new.md", "--edition", "1.0.0", "--text-file", str(source)]
        p = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(self.target.exists())
        plan = json.loads(p.stdout)["plan_sha256"]
        p = subprocess.run(command+["--apply","--expected-plan",plan],capture_output=True,text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertTrue(json.loads(p.stdout)["readback_verified"])
        self.assertEqual(source.read_text(), SOURCE)
