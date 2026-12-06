import hashlib
import json
import os
import platform
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import fleet, manifest, selection

@unittest.skipUnless(sys.platform == "linux" and platform.machine().lower() in ("x86_64","amd64"), "Linux AMD64 selection only")
class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.releases = self.root / "releases"
        self.releases.mkdir(mode=0o700)
        self.a, self.b = "a"*40, "b"*40
        self.refs = {}
        for slot in (self.a,self.b):
            payload = self.releases / slot
            payload.mkdir(mode=0o700)
            for name in fleet.REQUIRED:
                p = payload / name
                p.parent.mkdir(parents=True,exist_ok=True)
                p.write_bytes((slot+"\n").encode() if name=="SOURCE-COMMIT" else b"fixture")
            obj = {"schema_version":1,"kind":"ucli-fleet-bundle","platform":"linux-amd64",
                   "source_commit":slot,"payload":manifest.snapshot(payload)}
            raw = json.dumps(obj).encode()
            approval = self.root / (slot+".json")
            approval.write_bytes(raw)
            self.refs[slot] = (str(approval),hashlib.sha256(raw).hexdigest())
    def select(self,slot,expected="absent",apply=True):
        return selection.select(str(self.root),slot,*self.refs[slot],expected,apply=apply)
    def rollback(self,slot,expected,apply=True):
        return selection.rollback(str(self.root),slot,*self.refs[slot],expected,apply=apply)
    def state(self):
        return selection.status(str(self.root))
    def test_preview_no_write(self):
        r=self.select(self.a,apply=False)
        self.assertFalse(r["applied"])
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_initial_select_and_permissions(self):
        r=self.select(self.a)
        self.assertEqual(self.state()["state_sha256"],r["state_sha256"])
        self.assertEqual((self.root/"selection.json").stat().st_mode & 0o777,0o600)
        self.assertFalse(r["launcher_changed"])
    def test_update_and_rollback(self):
        a=self.select(self.a)
        b=self.select(self.b,a["state_sha256"])
        r=self.rollback(self.a,b["state_sha256"])
        self.assertEqual(r["selection"]["active"]["slot"],self.a)
        self.assertEqual(r["selection"]["previous"]["slot"],self.b)
    def test_stale_state_no_write(self):
        a=self.select(self.a)
        with self.assertRaises(ValueError): self.select(self.b)
        self.assertEqual(self.state()["state_sha256"],a["state_sha256"])
    def test_wrong_rollback_no_write(self):
        a=self.select(self.a)
        with self.assertRaises(ValueError): self.rollback(self.b,a["state_sha256"])
    def test_tampered_previous_denied(self):
        a=self.select(self.a);b=self.select(self.b,a["state_sha256"])
        (self.releases/self.a/"LICENSE").write_bytes(b"tampered")
        with self.assertRaises(ValueError): self.rollback(self.a,b["state_sha256"])
        self.assertEqual(self.state()["state_sha256"],b["state_sha256"])
    def test_replace_failure_preserves_state(self):
        a=self.select(self.a)
        with patch("ucli.selection.os.replace",side_effect=OSError("fixture failure")):
            with self.assertRaises(OSError): self.select(self.b,a["state_sha256"])
        self.assertEqual(self.state()["state_sha256"],a["state_sha256"])
        self.assertEqual(list(self.root.glob(".selection-*")),[])
    def test_post_replace_failure_requires_readback(self):
        a=self.select(self.a)
        real=os.fsync
        calls=[]
        def fail(fd):
            calls.append(fd)
            if len(calls)==2: raise OSError("fixture fsync failure")
            return real(fd)
        with patch("ucli.selection.os.fsync",side_effect=fail):
            with self.assertRaisesRegex(ValueError,"uncertain"): self.select(self.b,a["state_sha256"])
        self.assertEqual(self.state()["selection"]["active"]["slot"],self.b)
    def test_lock_contention(self):
        with selection._locked(str(self.root)):
            with self.assertRaisesRegex(ValueError,"busy"): self.select(self.a)
    def test_symlink_state_denied(self):
        p=self.root/"selection.json";p.symlink_to(self.root/(self.a+".json"))
        with self.assertRaises(OSError): self.select(self.a)
    def test_insecure_workspace_denied(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError): self.select(self.a)
        self.root.chmod(0o700)
    def test_symlink_release_denied(self):
        link=self.releases/("c"*40);link.symlink_to(self.releases/self.a,target_is_directory=True)
        with self.assertRaises(ValueError):
            selection.select(str(self.root),"c"*40,*self.refs[self.a],"absent")
    def test_no_execution_or_network(self):
        with patch("subprocess.run",side_effect=AssertionError),patch("socket.socket",side_effect=AssertionError):
            self.select(self.a)

    def test_cli_preview_and_stale(self):
        import contextlib, io
        from ucli.cli import main
        args = ["fleet", "select", str(self.root), self.a, *self.refs[self.a], "absent"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(args), 0)
        self.assertFalse(json.loads(out.getvalue())["applied"])
        self.select(self.a)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(args+["--apply"]), 1)

    def test_readback_failure_requires_reconciliation(self):
        a=self.select(self.a)
        original=selection._read
        calls=[]
        def fail(fd):
            calls.append(fd)
            if len(calls)==2: raise OSError("fixture read failure")
            return original(fd)
        with patch("ucli.selection._read",side_effect=fail):
            with self.assertRaisesRegex(ValueError,"uncertain"):
                self.select(self.b,a["state_sha256"])
        self.assertEqual(self.state()["selection"]["active"]["slot"],self.b)
