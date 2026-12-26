"""Standalone qualification of private retention failure outcomes."""
import contextlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import incident_retention as ret
from test_incident import sample


@unittest.skipUnless(sys.platform == "linux", "Linux private publication")
class RetentionOutcomeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source.json"
        self.source.write_text(json.dumps(sample()))
        self.source.chmod(0o600)
        self.destination = self.root / "destination.json"

    @contextlib.contextmanager
    def close_failure(self):
        real_close = os.close
        real_directory = ret._directory
        descriptors = set()
        def directory(path, stack):
            fd, name = real_directory(path, stack)
            descriptors.add(fd)
            return fd, name
        def close(fd):
            real_close(fd)
            if fd in descriptors:
                descriptors.remove(fd)
                raise OSError("synthetic private close failure")
        with patch.object(ret, "_directory", side_effect=directory), patch.object(ret.os, "close", side_effect=close):
            yield

    def test_retention_close_after_publication_not_refused(self):
        with self.close_failure():
            r = ret.retain(self.source, self.destination, True)
        self.assertEqual(r["status"], "publication-uncertain")
        self.assertFalse(r["ok"])
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())

    def test_collision_and_unlink_failure_reports_stage(self):
        real_link = os.link
        def collide(*args, **kwargs):
            self.destination.write_bytes(b"winner")
            return real_link(*args, **kwargs)
        with patch.object(ret.os, "link", side_effect=collide), patch.object(ret.os, "unlink", side_effect=OSError("private")):
            r = ret.retain(self.source, self.destination, True)
        self.assertEqual(r["status"], "staging-uncertain")
        self.assertEqual(self.destination.read_bytes(), b"winner")
        stages = list(self.root.glob(".ucli-incident-*"))
        self.assertEqual(len(stages), 1)
        self.assertEqual(stages[0].read_bytes(), self.source.read_bytes())
        self.assertEqual(stages[0].stat().st_mode & 0o777, 0o600)

    def test_prepublication_sync_and_cleanup_failure_reports_stage(self):
        with patch.object(ret.os, "fsync", side_effect=OSError("private")), patch.object(ret.os, "unlink", side_effect=OSError("private")):
            r = ret.retain(self.source, self.destination, True)
        self.assertEqual(r["status"], "staging-uncertain")
        self.assertFalse(self.destination.exists())
        self.assertEqual(len(list(self.root.glob(".ucli-incident-*"))), 1)

    def test_postlink_unlink_failure_reports_publication_uncertainty(self):
        with patch.object(ret.os, "unlink", side_effect=OSError("private")):
            r = ret.retain(self.source, self.destination, True)
        self.assertEqual(r["status"], "publication-uncertain")
        stages = list(self.root.glob(".ucli-incident-*"))
        self.assertEqual(len(stages), 1)
        self.assertEqual(self.destination.stat().st_ino, stages[0].stat().st_ino)
        self.assertEqual(self.destination.read_bytes(), self.source.read_bytes())
