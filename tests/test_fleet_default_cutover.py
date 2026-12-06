import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("cutover",Path(__file__).resolve().parents[1]/"tools/fleet_default_cutover.py")
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)

class CutoverImportTests(unittest.TestCase):
    def test_import_on_nonlinux_without_fcntl(self):
        with patch.object(sys, "platform", "win32"), patch.dict(sys.modules, {"fcntl": None}):
            fresh = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fresh)
            with self.assertRaises(ValueError):
                fresh.execute("unused", "a"*64, "inspect")

@unittest.skipUnless(sys.platform=="linux","Linux-only")
class CutoverTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.home=Path(t.name).resolve();self.root=self.home/".local/state/ucli-default-cutover-test";self.root.mkdir(parents=True,mode=0o700)
        self.bin=self.root/"fixture-bin";self.bin.mkdir(mode=0o700)
        self.old=b"old";self.new=b"new"
        for n,b in zip(c.NAMES,(self.old,self.new)):
            (self.bin/n).write_bytes(b);(self.bin/n).chmod(0o700)
        self.plan={"schema_version":1,"kind":"ucli-default-cutover","host":os.uname().nodename,"source_commit":"a"*40,"default_sha256":c.digest(self.old),"preview_sha256":c.digest(self.new),"catalog_sha256":"b"*64,"fixture":True}
        self.write()
        p=patch.object(c.Path,"home",return_value=self.home);p.start();self.addCleanup(p.stop)
    def write(self):
        p=self.root/"plan.json";p.write_text(json.dumps(self.plan,sort_keys=True));p.chmod(0o600);self.pin=c.digest(p.read_bytes())
    def act(self,a="inspect",fixture=True):return c.execute(str(self.root),self.pin,a,fixture)
    def test_inspect(self):
        self.assertEqual(self.act()["active_sha256"],c.digest(self.old));self.assertFalse((self.root/c.BACKUP).exists())
    def test_apply_rollback(self):
        self.assertTrue(self.act("apply")["last_good_retained"])
        self.assertEqual((self.bin/"ucli").read_bytes(),self.new)
        self.act("rollback");self.assertEqual((self.bin/"ucli").read_bytes(),self.old)
        self.assertEqual((self.root/c.BACKUP).read_bytes(),self.old)
    def test_replay_fence(self):
        self.act("apply");self.act("rollback")
        with self.assertRaises(ValueError):self.act("apply")
    def test_wrong_pin(self):
        self.pin="0"*64
        with self.assertRaises(ValueError):self.act("apply")
    def test_mode_scope(self):
        with self.assertRaises(ValueError):self.act("apply",False)
    def test_wrong_host(self):
        self.plan["host"]="other";self.write()
        with self.assertRaises(ValueError):self.act("apply")
    def test_stale_preview(self):
        (self.bin/"ucli-managed-preview").write_bytes(b"changed")
        with self.assertRaises(ValueError):self.act("apply")
    def test_symlink(self):
        p=self.bin/"ucli";p.unlink();p.symlink_to("ucli-managed-preview")
        with self.assertRaises(OSError):self.act("apply")
    def test_tamper_backup(self):
        self.act("apply");(self.root/c.BACKUP).write_bytes(b"wrong")
        with self.assertRaises(ValueError):self.act("rollback")
    def test_pre_replace_failure(self):
        with patch.object(c.os,"replace",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):self.act("apply")
        self.assertEqual((self.bin/"ucli").read_bytes(),self.old)
        self.assertEqual((self.root/c.BACKUP).read_bytes(),self.old)
    def test_post_replace_failure(self):
        fsync=os.fsync
        def fail(fd):
            if (self.bin/"ucli").read_bytes()==self.new:raise OSError("fixture")
            return fsync(fd)
        with patch.object(c.os,"fsync",side_effect=fail):
            with self.assertRaisesRegex(ValueError,"uncertain"):self.act("apply")
        self.assertEqual(self.act()["active_sha256"],c.digest(self.new))
        self.act("rollback")
