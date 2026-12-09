import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("signed_lifecycle_bootstrap",Path(__file__).resolve().parents[1]/"tools/signed_lifecycle_bootstrap.py")
boot=importlib.util.module_from_spec(spec)
spec.loader.exec_module(boot)

@unittest.skipUnless(sys.platform=="linux","Linux bootstrap")
class BootstrapTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)/"controller"
        self.root.mkdir(mode=0o700)
        (self.root/"ucli").mkdir(mode=0o700)
        self.files={}
        for name in ("__init__","signed_managed_launcher","selection","artifact_selection","fleet_signature","ssh_guard","signed_lifecycle","fleet","activation","runtime_guard","native_guard"):
            path=self.root/"ucli"/(name+".py")
            path.write_bytes(b"fixture")
            path.chmod(0o600)
            self.files[str(path.relative_to(self.root))]=hashlib.sha256(b"fixture").hexdigest()
        self.manifest=Path(t.name)/"manifest.json"
        self.rewrite()
    def rewrite(self):
        raw=json.dumps({"schema_version":1,"source_commit":"a"*40,"files":self.files}).encode()
        self.manifest.write_bytes(raw)
        self.manifest.chmod(0o600)
        self.digest=hashlib.sha256(raw).hexdigest()
    def verify(self):
        return boot.verify(str(self.root),self.manifest,self.digest)
    def test_exact(self):
        self.assertEqual(self.verify(),self.root)
    def test_wrong_manifest(self):
        with self.assertRaises(ValueError):boot.verify(str(self.root),self.manifest,"0"*64)
    def test_modified_controller(self):
        (self.root/"ucli/selection.py").write_bytes(b"tampered")
        with self.assertRaises(ValueError):self.verify()
    def test_extra_import(self):
        (self.root/"ucli/extra.py").write_bytes(b"x")
        with self.assertRaises(ValueError):self.verify()
    def test_symlink(self):
        p=self.root/"ucli/selection.py";p.unlink();p.symlink_to(self.root/"ucli/fleet.py")
        with self.assertRaises(OSError):self.verify()
    def test_insecure_file(self):
        (self.root/"ucli/selection.py").chmod(0o644)
        with self.assertRaises(ValueError):self.verify()
    def test_extra_root(self):
        (self.root/"unexpected.py").write_bytes(b"x")
        with self.assertRaises(ValueError):self.verify()
