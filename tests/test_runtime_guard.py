import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import runtime_guard as rg

@unittest.skipUnless(os.name=="posix","POSIX fixture")
class RuntimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.root=Path(self.t.name).resolve()
        self.r=self.root/"stdlib";self.r.mkdir(mode=0o700)
        self.f=self.r/"module.py";self.f.write_bytes(b"fixture");self.f.chmod(0o600)
    def scan(self):return rg._scan({self.r},{self.r})
    def test_stable_and_tamper(self):
        a=self.scan();self.assertEqual(a,self.scan())
        self.f.write_bytes(b"changed")
        self.assertNotEqual(a["sha256"],self.scan()["sha256"])
    def test_extra_file(self):
        a=self.scan();(self.r/"extra.py").write_bytes(b"x");(self.r/"extra.py").chmod(0o600)
        self.assertNotEqual(a["sha256"],self.scan()["sha256"])
    def test_external_symlink(self):
        p=self.root/"outside";p.write_bytes(b"x")
        (self.r/"link").symlink_to(p)
        with self.assertRaises(ValueError):self.scan()
    def test_approved_regular_symlink(self):
        (self.r/"link").symlink_to(self.f)
        a=self.scan();self.f.write_bytes(b"new")
        self.assertNotEqual(a["sha256"],self.scan()["sha256"])
    def test_mode_refusal(self):
        self.f.chmod(0o666)
        with self.assertRaises(ValueError):self.scan()
    def test_limits(self):
        with patch.object(rg,"MAX_ENTRIES",1):
            with self.assertRaises(ValueError):self.scan()
        with patch.object(rg,"MAX_BYTES",1):
            with self.assertRaises(ValueError):self.scan()
