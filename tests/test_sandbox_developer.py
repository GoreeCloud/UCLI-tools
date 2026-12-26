import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import sandbox_developer as dev, resource_guard, registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


class MonitorTests(unittest.TestCase):
    def test_catalog(self):
        for name in ("monitor","python-check"):
            item=registry.describe("ucli.sandbox."+name)["capabilities"][0]
            self.assertFalse(item["remote_execution_allowed"])
            self.assertEqual(item["mesh"]["state"],"required-unqualified")

    def row(self,state="active"):
        return {"unit":"ucli-resource-"+"a"*32+".service","active":state,"load":"loaded","description":"private"}

    def test_summarize(self):
        self.assertEqual(dev._summarize(b"[]"),dict.fromkeys(("active","transitioning","inactive","failed"),0))
        rows=[self.row(),dict(self.row("activating"),unit="ucli-resource-"+"b"*32+".service")]
        self.assertEqual(dev._summarize(json.dumps(rows).encode()),{"active":1,"transitioning":1,"inactive":0,"failed":0})
        for model in ([self.row(),self.row()],[dict(self.row(),unit="other.service")],[self.row("unknown")],
                      [dict(self.row(),load="not-found")], {"unit":"x"}):
            with self.assertRaises(ValueError):
                dev._summarize(json.dumps(model).encode())

    def test_monitor_no_raw_payload_or_mutation(self):
        def run(args,**kwargs):
            kwargs["stdout"].write(json.dumps([self.row("failed")]).encode())
            return subprocess.CompletedProcess(args,0)
        with patch.object(resource_guard,"_environment",return_value={}),patch.object(dev.subprocess,"run",side_effect=run) as call:
            result=dev.monitor()
        self.assertEqual(result["status"],"failed-units-observed")
        self.assertEqual(result["counts"]["failed"],1)
        self.assertNotIn("private",json.dumps(result))
        self.assertFalse(result["automatic_repair"])
        self.assertEqual(call.call_args.args[0][2],"list-units")

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in real manager")
    def test_actual_monitor(self):
        result=dev.monitor()
        self.assertTrue(result["observed"],result)
        self.assertFalse(result["host_wide_health_verified"])


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class SyntaxTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.manifest=self.root/"manifest.json"
        self.files=[{"name":"first.py","sha256":self.write("first.py",b"raise RuntimeError('must never execute')\n")},
                    {"name":"second.py","sha256":self.write("second.py",b"import nonexistent_fixture_module\n")}]
        self.pin=self.model(self.files)

    def write(self,name,raw):
        p=self.root/name
        p.write_bytes(raw)
        p.chmod(0o600)
        return sha(raw)

    def model(self,files):
        return self.write("manifest.json",json.dumps({"schema_version":1,"files":files}).encode())

    def invoke(self,pin=None):
        return dev.python_check(str(self.root),str(self.manifest),self.pin if pin is None else pin)

    def test_invalid_manifest_and_drift_before_launch(self):
        with patch.object(resource_guard,"_run_isolated",side_effect=AssertionError("must not execute")):
            for model in ([],self.files+self.files,[dict(self.files[0],name="../first.py")],
                          [dict(self.files[0],sha256="0"*64)]):
                self.assertFalse(self.invoke(self.model(model))["ok"])
            self.model(self.files)
            self.write("second.py",b"changed")
            self.assertFalse(self.invoke()["ok"])

    def test_response_and_cleanup_failure(self):
        for status,raw,expected in (("complete",b'{"compiled":2}',"complete"),
                                      ("complete",b'{"compiled":1}',"syntax-rejected"),
                                      ("complete",b'{"compiled":true}',"unavailable-or-refused"),
                                      ("cleanup-unconfirmed",b'{"compiled":2}',"cleanup-unconfirmed")):
            with patch.object(dev.lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=(status,raw)):
                result=self.invoke()
            self.assertEqual(result["status"],expected)
            self.assertFalse(result["source_executed"])
            self.assertFalse(result["source_imported"])
            self.assertNotIn("RuntimeError",json.dumps(result))

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in actual resource guard")
    def test_actual_compilation_without_execution(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["files_compiled"],2)
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})
        self.files[1]["sha256"]=self.write("second.py",b"def broken(:\n")
        result=self.invoke(self.model(self.files))
        self.assertEqual(result["status"],"syntax-rejected",result)
        self.assertEqual(result["failed_file_index"],2)


if __name__=="__main__":
    unittest.main()
