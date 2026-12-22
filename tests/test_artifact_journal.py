import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from test_artifact_transaction import Fixture
from ucli.artifact_journal import PublisherJournal
from ucli.artifact_retention import plan
from ucli.artifact_transaction import Recovery, UncertainTransaction, execute


class PersistentFixture(Fixture):
    def __init__(self, root):
        super().__init__()
        self.journal = PublisherJournal(root, "Android", "fixture")
        self.lock = self.journal.lock
        self.pending = self.journal.pending

    def check(self):
        self.journal.pending()

    def begin(self, expected, recovery):
        self.journal.begin(expected, recovery)
        if self.fault == "interrupt":
            raise KeyboardInterrupt()

    def finish(self, digest):
        self.journal.finish(digest)


class PublisherPlatformTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "linux", "Linux is covered by the persistence suite")
    def test_unsupported_platform_fails_before_open(self):
        with self.assertRaisesRegex(NotImplementedError, "Linux publisher host"):
            PublisherJournal(".", "Android", "fixture")


@unittest.skipUnless(sys.platform == "linux", "Linux publisher journal")
class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = PersistentFixture(self.root)
        self.plan = plan("Android", "fixture", self.fixture.items, complete=True,
                         incoming=self.fixture.staged)

    def lock(self, journal=None):
        return (journal or self.fixture.journal).lock("Android", "fixture")

    def test_coordinator_commits_and_keeps_latest_receipt(self):
        digest = execute(self.fixture, self.plan, approved=True)
        self.assertEqual([a.build for a in self.fixture.items], [4, 5, 6])
        reopened = PublisherJournal(self.root, "Android", "fixture")
        with self.lock(reopened):
            pending, completion = reopened.inspect()
            self.assertIsNone(pending)
            self.assertEqual(completion["result_sha256"], digest)
            self.assertEqual(completion["intent"]["plan"]["incoming"]["build"], 6)
            self.assertEqual(completion["intent"]["recovery"][0]["artifact"]["build"], 3)

    def test_uncertain_provider_keeps_intent_and_no_second_attempt(self):
        self.fixture.fault = "retire"
        with self.assertRaises(UncertainTransaction):
            execute(self.fixture, self.plan, approved=True)
        self.assertEqual([a.build for a in self.fixture.items], [4, 5])
        with self.lock():
            pending, completion = self.fixture.journal.inspect()
            self.assertIsNone(completion)
            self.assertEqual(pending["recovery"][0]["receipt"], "receipt-id3")
        second = PersistentFixture(self.root)
        with self.assertRaises(UncertainTransaction):
            execute(second, self.plan, approved=True)
        self.assertEqual(second.events, [])

    def test_real_process_exit_keeps_pending_and_releases_lock(self):
        child = """
import os, sys
from test_artifact_journal import PersistentFixture, execute, plan
obj = PersistentFixture(sys.argv[1])
expected = plan("Android", "fixture", obj.items, complete=True, incoming=obj.staged)
original = obj.begin
def exit_after_begin(expected, recovery):
    original(expected, recovery)
    os._exit(73)
obj.begin = exit_after_begin
execute(obj, expected, approved=True)
"""
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join((str(Path(__file__).resolve().parent),
                                            str(Path(__file__).resolve().parents[1])))
        done = subprocess.run([sys.executable, "-B", "-c", child, str(self.root)],
                              env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(done.returncode, 73, done.stderr)
        with self.lock():
            pending, completion = self.fixture.journal.inspect()
            self.assertEqual(pending["plan"]["incoming"]["build"], 6)
            self.assertIsNone(completion)

    def test_same_scope_concurrent_process_refused(self):
        child = """
import sys
from ucli.artifact_journal import PublisherJournal
from ucli.artifact_transaction import UncertainTransaction
try:
    with PublisherJournal(sys.argv[1], "Android", "fixture").lock("Android", "fixture"):
        pass
except UncertainTransaction:
    sys.exit(74)
"""
        with self.lock():
            done = subprocess.run([sys.executable, "-B", "-c", child, str(self.root)],
                                  text=True, capture_output=True, timeout=10)
            self.assertEqual(done.returncode, 74, done.stderr)
            other = PublisherJournal(self.root, "Android", "other")
            with other.lock("Android", "other"):
                self.assertFalse(other.pending())

    def test_scope_and_private_files(self):
        with self.assertRaises(ValueError):
            self.fixture.journal.pending()
        self.root.chmod(0o755)
        with self.assertRaises(ValueError), self.lock():
            pass
        self.root.chmod(0o700)
        other = self.root / "outside"
        other.touch()
        (self.root / "Android.fixture.lock").symlink_to(other)
        with self.assertRaises(OSError), self.lock():
            pass
        self.assertEqual(other.read_bytes(), b"")

    def test_bad_receipt_or_completion_leaves_safe_state(self):
        with self.lock():
            with self.assertRaises(ValueError):
                self.fixture.journal.begin(self.plan, ())
            self.assertFalse(self.fixture.journal.pending())
            recovery = (Recovery(self.plan.retired[0], "fixture-recovery"),)
            self.fixture.journal.begin(self.plan, recovery)
            with self.assertRaises(ValueError):
                self.fixture.journal.finish("bad")
            self.assertTrue(self.fixture.journal.pending())
            pending, _ = self.fixture.journal.inspect()
            self.assertEqual(pending["version"], 1)
            self.assertEqual(pending["recovery"][0]["receipt"], "fixture-recovery")
