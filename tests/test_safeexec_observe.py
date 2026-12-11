import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import safeexec, safeexec_observe, safeexec_apply
from ucli.cli import main


@unittest.skipUnless(sys.platform == "linux", "Linux private workspace")
class ObserveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.src = self.root / "source"
        self.dst = self.root / "destination"
        self.src.write_bytes(b"fixture")
        self.pin = safeexec.copy_plan(self.src, self.dst)["plan_sha256"]

    def observe(self):
        return safeexec_observe.observe(self.src, self.dst, self.pin)

    def crash(self, boundary):
        # Kill the disposable copy process at an actual syscall boundary,
        # without executing its cleanup. No host power interruption.
        code = """
import os, stat, sys
from ucli import safeexec_apply as m
src,dst,pin,boundary=sys.argv[1:]
link,unlink,fsync=os.link,os.unlink,os.fsync
def after_link(*a,**k):
    link(*a,**k)
    if boundary=="link":os._exit(77)
def after_unlink(*a,**k):
    unlink(*a,**k)
    if boundary=="unlink":os._exit(77)
def after_sync(fd):
    fsync(fd)
    if boundary=="stage" and stat.S_ISREG(os.fstat(fd).st_mode):os._exit(77)
os.link,os.unlink,os.fsync=after_link,after_unlink,after_sync
m.copy_reviewed(src,dst,pin,apply=True)
"""
        r = subprocess.run([sys.executable, "-B", "-c", code, str(self.src),
                            str(self.dst), self.pin, boundary], timeout=15)
        self.assertEqual(r.returncode, 77)

    def test_interrupted_before_publication(self):
        self.crash("stage")
        r = self.observe()
        self.assertEqual(r["status"], "destination-absent-with-staging")
        self.assertEqual(r["staging_entries"], 1)
        self.assertFalse(r["retry_authorized"])
        self.assertFalse(self.dst.exists())
        self.assertEqual(len(list(self.root.iterdir())), 2)
        # A killed process releases its lock, but its retained stage
        # blocks both reviewed preview and explicitly requested apply.
        for apply in (False, True):
            attempt = safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=apply)
            self.assertEqual(attempt["status"], "unresolved-staging")
            self.assertFalse(attempt["published"])
            self.assertFalse(self.dst.exists())
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_interrupted_after_link(self):
        self.crash("link")
        r = self.observe()
        self.assertEqual(r["status"], "destination-matches-with-staging")
        self.assertTrue(r["linked_stage_observed"])
        self.assertFalse(r["ok"])
        self.assertEqual(self.dst.stat().st_nlink, 2)
        self.assertFalse(r["repair_authorized"])

    def test_interrupted_after_unlink(self):
        self.crash("unlink")
        r = self.observe()
        self.assertEqual(r["status"], "destination-matches")
        self.assertTrue(r["ok"])
        self.assertFalse(r["durability_confirmed"])
        self.assertFalse(r["execution_provenance_verified"])
        self.assertEqual(self.dst.read_bytes(), b"fixture")

    def test_conflict_and_plan_drift(self):
        self.dst.write_bytes(b"different")
        self.dst.chmod(0o600)
        self.assertEqual(self.observe()["status"], "destination-conflict")
        self.src.write_bytes(b"changed")
        self.assertEqual(self.observe()["status"], "plan-changed")
        self.assertEqual(self.dst.read_bytes(), b"different")

    def test_symlink_and_unaccounted_links(self):
        self.dst.symlink_to(self.src)
        self.assertEqual(self.observe()["status"], "indeterminate")
        self.dst.unlink()
        self.dst.write_bytes(b"fixture")
        self.dst.chmod(0o600)
        os.link(self.dst, self.root/"other")
        self.assertEqual(self.observe()["status"], "indeterminate")

    def test_inventory_bound_and_unsafe_stage(self):
        (self.root/".ucli-stage-bad").mkdir()
        self.assertEqual(self.observe()["status"], "indeterminate")
        with patch("ucli.safeexec_apply.ENTRY_LIMIT", 1):
            self.assertEqual(self.observe()["status"], "indeterminate")

    def test_actual_advisory_lock_conflict_and_release(self):
        import fcntl
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(self.observe()["status"], "workspace-busy")
            for apply in (False, True):
                r = safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=apply)
                self.assertEqual(r["status"], "workspace-busy")
                self.assertFalse(r["published"])
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.assertEqual(self.observe()["status"], "destination-absent")
            self.assertTrue(safeexec_apply.copy_reviewed(self.src, self.dst, self.pin)["ok"])
            self.assertEqual(safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)["status"],
                             "workspace-busy")
        finally:
            os.close(fd)
        self.assertTrue(safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)["ok"])

    def test_stage_inventory_refuses_unknown_or_excess(self):
        q = self.root/".ucli-stage-unknown"
        q.mkdir()
        self.assertFalse(safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)["ok"])
        self.assertTrue(q.is_dir())
        q.rmdir()
        with patch("ucli.safeexec_apply.ENTRY_LIMIT", 0):
            self.assertFalse(safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)["ok"])
        self.assertFalse(self.dst.exists())

    def test_continuity_witness_detects_identical_content_replacement(self):
        r = safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)
        self.assertTrue(r["ok"])
        retained = r["continuity_witness_sha256"]
        self.assertEqual(len(retained), 64)
        self.assertEqual(self.observe()["continuity_witness_sha256"], retained)
        def verify(pin=retained):
            return safeexec_observe.witness(self.src, self.dst, self.pin, pin)
        self.assertTrue(verify()["witness_matched"])
        self.assertFalse(verify()["execution_provenance_verified"])
        self.assertFalse(verify()["signer_authenticated"])
        self.assertFalse(verify("0"*64)["ok"])
        old = self.root/"prior"
        self.dst.rename(old)
        self.dst.write_bytes(old.read_bytes())
        self.dst.chmod(0o600)
        self.assertEqual(self.observe()["status"], "destination-matches")
        changed = verify()
        self.assertTrue(changed["content_matches"])
        self.assertEqual(changed["status"], "witness-changed")
        self.assertFalse(changed["ok"])
        self.assertEqual(old.read_bytes(), self.dst.read_bytes())
        self.assertFalse(changed["repair_authorized"])

    def test_witness_metadata_and_cli_refusal(self):
        r = safeexec_apply.copy_reviewed(self.src, self.dst, self.pin, apply=True)
        retained = r["continuity_witness_sha256"]
        with self.assertRaises(ValueError):
            safeexec_observe.witness(self.src, self.dst, self.pin, "bad")
        args = ["file", "copy-witness", str(self.src), str(self.dst), self.pin, retained]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 0)
        self.assertTrue(json.loads(out.getvalue())["witness_matched"])
        before = self.dst.stat()
        os.utime(self.dst, ns=(before.st_atime_ns, before.st_mtime_ns+1000000000))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args), 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "witness-changed")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(args+["--apply"])

    def test_no_witness_for_interrupted_stage(self):
        self.crash("stage")
        self.assertNotIn("continuity_witness_sha256", self.observe())
        r = safeexec_observe.witness(self.src, self.dst, self.pin, "0"*64)
        self.assertEqual(r["status"], "destination-absent-with-staging")
        self.assertFalse(r["witness_matched"])
        self.assertFalse(r["retry_authorized"])

    def test_absent_and_cli_no_apply(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["file","copy-observe",str(self.src),str(self.dst),self.pin]),1)
        r = json.loads(out.getvalue())
        self.assertEqual(r["status"], "destination-absent")
        self.assertFalse(r["writes_performed"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["file","copy-observe",str(self.src),str(self.dst),self.pin,"--apply"])
