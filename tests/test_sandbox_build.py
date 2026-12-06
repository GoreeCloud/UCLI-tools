import hashlib
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox, sandbox_build

class BuildDispatchTests(unittest.TestCase):
    def test_fixed_runner(self):
        with patch.object(sandbox,"_export",return_value={"ok":True}) as run:
            self.assertEqual(sandbox.wheel_build("root","/tmp/sample-1.0.0-py3-none-any.whl")["development_profile"],"python-wheel-build-v1")
            run.assert_called_once_with("root","/tmp/sample-1.0.0-py3-none-any.whl",["python3","-I","-B","-S","-c",sandbox_build.WHEEL_BUILD,"sample-1.0.0-py3-none-any.whl"],False,wheel=True)

@unittest.skipUnless(sys.platform=="linux","Linux sandbox only")
class BuildLiveTests(unittest.TestCase):
    def setUp(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        a=tempfile.TemporaryDirectory(dir="/tmp")
        b=tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(a.cleanup)
        self.addCleanup(b.cleanup)
        self.root=Path(a.name)
        self.out=Path(b.name)
        self.target=self.out/"sample-1.0.0-py3-none-any.whl"
        self.put("wheel.json",'{"name":"sample","version":"1.0.0"}')
        self.put("sample.py","raise RuntimeError('must not import')\n")

    def put(self,name,data):
        p=self.root/name
        p.write_text(data)
        p.chmod(0o600)

    def build(self,apply=True):
        return sandbox.wheel_build(str(self.root),str(self.target),apply)

    def test_preview_no_execution(self):
        with patch.object(sandbox,"_workspace") as run:
            self.assertFalse(self.build(False)["created"])
            run.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_reproducible_integrity_and_no_import(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        first=self.build()
        self.assertTrue(first["ok"],first)
        data=self.target.read_bytes()
        self.assertEqual(first["sha256"],hashlib.sha256(data).hexdigest())
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode),0o600)
        self.assertTrue(sandbox.wheel_check(str(self.out))["ok"])
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(self.target.read_bytes(),data)
        self.target.unlink()
        second=self.build()
        self.assertEqual(first["sha256"],second["sha256"])
        self.assertEqual(self.target.read_bytes(),data)
        self.assertEqual({p.name:p.read_bytes() for p in self.root.iterdir()},before)

    def test_invalid_manifest_or_name(self):
        for spec in ('{"name":"sample","version":"1.0.0","dependencies":[]}',
                     '{"name":"sample","name":"sample","version":"1.0.0"}',
                     '{"name":"other","version":"1.0.0"}',
                     '{"name":"sample","version":"01.0.0"}'):
            self.put("wheel.json",spec)
            self.assertFalse(self.build()["ok"])
            self.assertFalse(self.target.exists())

    def test_no_build_hooks_or_extra_files(self):
        for name in ("setup.py","pyproject.toml","requirements.txt","sample.pth"):
            self.put(name,"raise RuntimeError('never run')")
            # A flat .py module named setup must be rejected as a build-hook name.
            self.assertFalse(self.build()["ok"])
            self.assertFalse(self.target.exists())
            (self.root/name).unlink()

    def test_syntax_and_size_denied(self):
        for data in ("def broken(:\n","#"+"x"*49152):
            self.put("sample.py",data)
            self.assertFalse(self.build()["ok"])
            self.assertFalse(self.target.exists())
