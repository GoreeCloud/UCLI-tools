import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from ucli import package_guard as pkg, resource_guard, registry, sandbox_lab


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Contracts(unittest.TestCase):
    def test_worker_and_registry(self):
        compile(pkg.WORKER,"worker","exec")
        for name in ("wheel-check","wheel-build","wheel-export"):
            item=registry.describe("ucli.sandbox."+name)["capabilities"][0]
            self.assertFalse(item["remote_execution_allowed"])
            self.assertEqual(item["mesh"]["state"],"required-unqualified")

    def test_check_bad_result_and_cleanup(self):
        for status,raw in (("cleanup-unconfirmed",b'{"members":4,"source_files":1,"expanded_bytes":100}'),
                           ("complete",b'{"members":4,"source_files":true,"expanded_bytes":100}')):
            with patch.object(pkg,"_execute",return_value=(status,raw)):
                if status=="complete":
                    with self.assertRaises(ValueError):
                        pkg._check(b"wheel","demo","1.0.0")
                else:
                    self.assertEqual(pkg._check(b"wheel","demo","1.0.0"),(status,{}))


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)/"source"
        self.dest=Path(self.tmp.name)/"output"
        self.root.mkdir(mode=0o700)
        self.dest.mkdir(mode=0o700)
        self.manifest=self.root/"manifest.json"
        self.output=self.dest/"demo-1.0.0-py3-none-any.whl"
        self.spec={"schema_version":1,"name":"demo","version":"1.0.0","files":[
            {"name":"demo.py","sha256":self.write(self.root/"demo.py",b"raise RuntimeError('not executed')\n")}]}
        self.pin=self.model(self.spec)

    def write(self,path,raw):
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def model(self,spec):
        return self.write(self.manifest,json.dumps(spec).encode())

    def build(self,pin=None):
        return pkg.build(str(self.root),str(self.manifest),self.pin if pin is None else pin)

    def export(self,pin,output=None):
        return pkg.export(str(self.root),str(self.manifest),self.pin,pin,str(output or self.output))

    def test_manifest_and_mutation_refused_before_launch(self):
        with patch.object(pkg,"_execute",side_effect=AssertionError("no execution")):
            for change in ({"name":"../demo"},{"version":"01.0.0"},{"files":[]},
                           {"files":self.spec["files"]*2},{"files":[dict(self.spec["files"][0],name="../demo.py")]},
                           {"files":[dict(self.spec["files"][0],sha256="0"*64)]}):
                self.assertFalse(self.build(self.model(dict(self.spec,**change)))["ok"])
            self.model(self.spec)
            self.write(self.root/"demo.py",b"changed")
            self.assertFalse(self.build()["ok"])

    def test_destination_refused_before_execution(self):
        with patch.object(pkg,"_execute",side_effect=AssertionError("no execution")):
            self.assertFalse(self.export("a"*64,self.root/self.output.name)["ok"])
            self.assertFalse(self.export("a"*64,self.dest/"wrong.whl")["ok"])
            self.output.write_bytes(b"prior")
            self.assertFalse(self.export("a"*64)["ok"])
        self.assertEqual(self.output.read_bytes(),b"prior")

    def test_digest_mismatch_and_cleanup(self):
        with patch.object(pkg,"_build",return_value=("complete",b"wheel",{})):
            self.assertEqual(self.export("0"*64)["status"],"result-mismatch")
        self.assertFalse(self.output.exists())
        with patch.object(pkg,"_build",return_value=("cleanup-unconfirmed",b"",{})):
            self.assertEqual(self.export("0"*64)["status"],"cleanup-unconfirmed")
        self.assertFalse(self.output.exists())

    def test_binary_read_does_not_relax_text_inputs(self):
        raw=b"\xff\x00\x80"
        pin=self.write(self.output,raw)
        self.assertEqual(sandbox_lab._private_bytes(self.output,pin,binary=True),raw)
        with self.assertRaises(ValueError):
            sandbox_lab._private_bytes(self.output,pin)
        self.output.chmod(0o644)
        with self.assertRaises(ValueError):
            sandbox_lab._private_bytes(self.output,pin,binary=True)

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in resource guard")
    def test_actual_deterministic_build_export_check(self):
        first=self.build()
        self.assertTrue(first["ok"],first)
        second=self.build()
        self.assertTrue(second["ok"],second)
        self.assertEqual(first["wheel_sha256"],second["wheel_sha256"])
        self.assertFalse(first["published"])
        self.assertFalse(self.output.exists())
        result=self.export(first["wheel_sha256"])
        self.assertTrue(result["ok"],result)
        self.assertTrue(result["published"])
        self.assertEqual(self.output.stat().st_mode&0o777,0o600)
        self.assertEqual(self.output.stat().st_nlink,1)
        raw=self.output.read_bytes()
        self.assertEqual(sha(raw),first["wheel_sha256"])
        checked=pkg.check(str(self.output),first["wheel_sha256"])
        self.assertTrue(checked["ok"],checked)
        self.assertFalse(checked["installed"])
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(z.read("demo.py"),(self.root/"demo.py").read_bytes())
            self.assertEqual(len(z.namelist()),4)
            self.assertTrue(all(x.date_time==(1980,1,1,0,0,0) for x in z.infolist()))
        self.assertFalse(self.export(first["wheel_sha256"])["ok"])
        self.assertEqual(self.output.read_bytes(),raw)
        self.assertFalse(pkg.check(str(self.output),"0"*64)["ok"])

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in resource guard")
    def test_actual_invalid_archives_refused(self):
        job,_=pkg._load(str(self.root),str(self.manifest),self.pin)
        status,raw,_=pkg._build(job)
        self.assertEqual(status,"complete")
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members={n:z.read(n) for n in z.namelist()}
        for changes in ({"demo.py":b"modified"},{"../escape.py":b"bad"},{"evil.pth":b"bad"},
                        {"demo-1.0.0.dist-info/RECORD":b"bad"}):
            out=io.BytesIO()
            with zipfile.ZipFile(out,"w") as z:
                for n,data in dict(members,**changes).items():
                    z.writestr(n,data)
            pin=self.write(self.output,out.getvalue())
            self.assertFalse(pkg.check(str(self.output),pin)["ok"])
        self.spec["files"][0]["sha256"]=self.write(self.root/"demo.py",b"def broken(:\n")
        self.assertFalse(self.build(self.model(self.spec))["ok"])


if __name__=="__main__":
    unittest.main()
