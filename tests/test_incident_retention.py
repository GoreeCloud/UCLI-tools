import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import incident, incident_retention
from ucli.cli import main
from test_incident import sample


@unittest.skipUnless(sys.platform == "linux", "Linux private retention only")
class RetentionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source.json"
        self.dest = self.root / "receipt.json"
        self.source.write_text(json.dumps(sample()), encoding="utf-8")
        self.source.chmod(0o600)

    def retain(self, apply=False):
        return incident_retention.retain(self.source, self.dest, apply)

    def test_preview_does_not_write(self):
        self.assertEqual(self.retain(), {"schema_version": 1, "ok": True, "status": "preview"})
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_exact_private_retention(self):
        before = self.source.read_bytes()
        self.assertEqual(self.retain(True)["status"], "retained")
        self.assertEqual(self.dest.read_bytes(), before)
        self.assertEqual(self.source.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
        self.assertEqual(self.dest.stat().st_nlink, 1)
        self.assertTrue(incident.validate(self.dest)["valid"])
        self.assertEqual(set(self.root.iterdir()), {self.source, self.dest})

    def test_collision_never_overwrites(self):
        self.dest.write_bytes(b"existing")
        for apply in (False, True):
            self.assertEqual(self.retain(apply)["status"], "destination-exists")
        self.assertEqual(self.dest.read_bytes(), b"existing")

    def test_invalid_oversized_or_nonprivate_source(self):
        self.source.write_bytes(b"{}")
        self.assertFalse(self.retain(True)["ok"])
        self.source.write_bytes(b" " * (incident.MAX_BYTES + 1))
        self.assertFalse(self.retain(True)["ok"])
        self.source.write_text(json.dumps(sample()))
        self.source.chmod(0o644)
        self.assertFalse(self.retain(True)["ok"])
        self.assertFalse(self.dest.exists())

    def test_nonprivate_destination_directory(self):
        folder = self.root / "public"
        folder.mkdir(mode=0o755)
        folder.chmod(0o755)
        self.dest = folder / "receipt.json"
        self.assertFalse(self.retain(True)["ok"])
        self.assertFalse(self.dest.exists())

    def test_symlink_and_hardlink_refusal(self):
        original = self.source
        link = self.root / "link"
        link.symlink_to(original)
        self.source = link
        self.assertFalse(self.retain(True)["ok"])
        self.source = original
        link.unlink()
        os.link(original, link)
        self.assertFalse(self.retain(True)["ok"])
        link.unlink()
        self.dest.symlink_to(original)
        self.assertFalse(self.retain(True)["ok"])
        self.assertEqual(self.dest.resolve(), original)

    def test_missing_directory_not_created(self):
        self.dest = self.root / "missing" / "receipt.json"
        self.assertFalse(self.retain(True)["ok"])
        self.assertFalse(self.dest.parent.exists())

    def test_collision_during_publication(self):
        real = os.link
        def race(*args, **kwargs):
            self.dest.write_bytes(b"winner")
            return real(*args, **kwargs)
        with patch("ucli.incident_retention.os.link", side_effect=race):
            self.assertEqual(self.retain(True)["status"], "destination-exists")
        self.assertEqual(self.dest.read_bytes(), b"winner")
        self.assertEqual(set(self.root.iterdir()), {self.source, self.dest})

    def test_file_fsync_failure_does_not_publish(self):
        with patch("ucli.incident_retention.os.fsync", side_effect=OSError("private detail")):
            self.assertEqual(self.retain(True)["status"], "refused")
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_directory_fsync_failure_preserves_uncertain_result(self):
        with patch("ucli.incident_retention.os.fsync", side_effect=[None, OSError("private detail")]):
            self.assertEqual(self.retain(True)["status"], "publication-uncertain")
        self.assertEqual(self.dest.read_bytes(), self.source.read_bytes())
        self.assertEqual(self.retain(True)["status"], "destination-exists")

    def test_cli_output_and_exit_codes(self):
        for args, expected in (([], 0), (["--apply"], 0), (["--apply"], 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    patch("subprocess.run", side_effect=AssertionError("execution")), \
                    patch("socket.socket", side_effect=AssertionError("network")):
                self.assertEqual(main(["incident", "retain", str(self.source), str(self.dest), *args]), expected)
            self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
            self.assertNotIn("EXAMPLE-01", out.getvalue() + err.getvalue())
            self.assertEqual(json.loads(out.getvalue())["ok"], expected == 0)


class PlatformTests(unittest.TestCase):
    def test_unsupported_platform_fails_closed(self):
        with patch("ucli.incident_retention.sys.platform", "win32"):
            self.assertEqual(incident_retention.retain("unused", "unused")["status"], "unsupported-platform")
