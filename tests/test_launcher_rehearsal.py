import hashlib
import os
import platform
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import launcher_rehearsal as r

@unittest.skipUnless(sys.platform=="linux" and platform.machine().lower() in ("x86_64","amd64"),"Linux AMD64 rehearsal")
class LauncherRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name).resolve()
        self.old=b"old launcher";self.new=b"new launcher"
        self.a=hashlib.sha256(self.old).hexdigest();self.b=hashlib.sha256(self.new).hexdigest()
        for name,data in [(r.ACTIVE,self.old),(r.PREVIEW,self.new)]:
            p=self.root/name;p.write_bytes(data);p.chmod(0o700)
        p=patch("ucli.launcher_rehearsal._scope");p.start();self.addCleanup(p.stop)
    def switch(self,apply=False):return r.switch(str(self.root),self.a,self.b,apply)
    def rollback(self,apply=False):return r.rollback(str(self.root),self.a,self.b,apply)
    def test_preview(self):
        self.assertFalse(self.switch()["applied"])
        self.assertFalse((self.root/r.BACKUP).exists())
    def test_switch_and_rollback(self):
        self.switch(True);self.assertEqual((self.root/r.ACTIVE).read_bytes(),self.new)
        self.assertEqual((self.root/r.BACKUP).read_bytes(),self.old)
        self.rollback(True);self.assertEqual((self.root/r.ACTIVE).read_bytes(),self.old)
        self.assertEqual((self.root/r.BACKUP).read_bytes(),self.old)
    def test_stale(self):
        with self.assertRaises(ValueError):r.switch(str(self.root),"0"*64,self.b,True)
        self.assertFalse((self.root/r.BACKUP).exists())
    def test_backup_exists(self):
        (self.root/r.BACKUP).write_bytes(self.old);(self.root/r.BACKUP).chmod(0o700)
        with self.assertRaises(ValueError):self.switch(True)
    def test_wrong_mode(self):
        (self.root/r.PREVIEW).chmod(0o755)
        with self.assertRaises(ValueError):self.switch(True)
    def test_link_refused(self):
        p=self.root/r.PREVIEW;p.unlink();p.symlink_to(self.root/r.ACTIVE)
        with self.assertRaises(OSError):self.switch(True)
    def test_pre_replace_failure(self):
        with patch("ucli.launcher_rehearsal.os.replace",side_effect=OSError("fixture")):
            with self.assertRaises(OSError):self.switch(True)
        self.assertEqual((self.root/r.ACTIVE).read_bytes(),self.old)
        self.assertEqual((self.root/r.BACKUP).read_bytes(),self.old)
    def test_post_replace_failure(self):
        real=os.fsync
        def fsync(fd):
            if (self.root/r.ACTIVE).read_bytes()==self.new:raise OSError("fixture")
            return real(fd)
        with patch("ucli.launcher_rehearsal.os.fsync",side_effect=fsync):
            with self.assertRaisesRegex(ValueError,"uncertain"):self.switch(True)
        self.assertEqual((self.root/r.ACTIVE).read_bytes(),self.new)
        self.rollback(True)
    def test_tampered_backup(self):
        self.switch(True);(self.root/r.BACKUP).write_bytes(b"bad")
        with self.assertRaises(ValueError):self.rollback(True)
