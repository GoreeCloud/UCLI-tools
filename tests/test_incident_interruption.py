"""Process-interruption rehearsals against disposable synthetic incident files."""
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ucli import incident, incident_retention
from test_incident import sample

# Child kills only itself, after a real filesystem operation. No production
# paths, injected source data, privileged execution or external processes.
CHILD = """
import os, signal, sys
sys.path.insert(0, sys.argv.pop(1))
from ucli import incident_retention as r
source, dest, point = sys.argv[1:]
real_sync, real_link, real_unlink = os.fsync, os.link, os.unlink
calls = 0
def stop():
    os.kill(os.getpid(), signal.SIGKILL)
def sync(fd):
    global calls
    real_sync(fd)
    calls += 1
    if (point == 'file-synced' and calls == 1) or (point == 'directory-synced' and calls == 2):
        stop()
def link(*args, **kwargs):
    real_link(*args, **kwargs)
    if point == 'published':
        stop()
def unlink(*args, **kwargs):
    real_unlink(*args, **kwargs)
    if point == 'staging-unlinked':
        stop()
r.os.fsync, r.os.link, r.os.unlink = sync, link, unlink
r.retain(source, dest, apply=True)
raise SystemExit(99)
"""


@unittest.skipUnless(sys.platform == "linux", "Linux process interruption rehearsal")
class InterruptionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source.json"
        self.dest = self.root / "receipt.json"
        self.data = json.dumps(sample()).encode()
        self.source.write_bytes(self.data)
        self.source.chmod(0o600)

    def interrupt(self, point):
        checkout = Path(__file__).resolve().parents[1]
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", CHILD, str(checkout),
             str(self.source), str(self.dest), point],
            cwd=self.root, env={"HOME": str(self.root), "PATH": "/usr/bin:/bin"},
            capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, -signal.SIGKILL)
        self.assertEqual(result.stdout + result.stderr, b"")
        self.assertEqual(self.source.read_bytes(), self.data)
        self.assertEqual(self.source.stat().st_nlink, 1)
        return sorted(self.root.glob(".ucli-incident-*"))

    def private_exact(self, path, links=1):
        info = path.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual(info.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
        self.assertEqual(info.st_nlink, links)
        self.assertEqual(path.read_bytes(), self.data)
        self.assertTrue(incident.validate(path)["valid"])

    def sync_directory(self):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def test_interruption_after_file_sync_before_publication(self):
        staging = self.interrupt("file-synced")
        self.assertFalse(self.dest.exists())
        self.assertEqual(len(staging), 1)
        self.private_exact(staging[0])
        # A preview does not prove a previous operation never published.
        # This fixture is quiescent, the exact final name is absent and the
        # staged bytes are independently verified. Explicit fixture cleanup.
        self.assertEqual(incident_retention.retain(self.source, self.dest)["status"], "preview")
        staging[0].unlink()
        self.sync_directory()
        self.assertEqual(incident_retention.retain(self.source, self.dest, True)["status"], "retained")
        self.private_exact(self.dest)

    def test_interruption_after_publication_before_staging_unlink(self):
        staging = self.interrupt("published")
        self.assertEqual(len(staging), 1)
        self.private_exact(self.dest, links=2)
        self.private_exact(staging[0], links=2)
        self.assertTrue(os.path.samestat(self.dest.stat(), staging[0].stat()))
        self.assertEqual(incident_retention.retain(self.source, self.dest, True)["status"], "destination-exists")
        # Remove ONLY the verified staging alias in the disposable test.
        staging[0].unlink()
        self.sync_directory()
        self.private_exact(self.dest)
        self.assertEqual(incident_retention.retain(self.source, self.dest, True)["status"], "destination-exists")

    def test_interruption_after_staging_unlink_before_directory_sync(self):
        self.assertEqual(self.interrupt("staging-unlinked"), [])
        self.private_exact(self.dest)
        self.assertEqual(incident_retention.retain(self.source, self.dest, True)["status"], "destination-exists")
        self.sync_directory()
        self.private_exact(self.dest)

    def test_interruption_after_directory_sync_before_readback(self):
        self.assertEqual(self.interrupt("directory-synced"), [])
        self.private_exact(self.dest)
        self.assertEqual(incident_retention.retain(self.source, self.dest, True)["status"], "destination-exists")
        self.private_exact(self.dest)
