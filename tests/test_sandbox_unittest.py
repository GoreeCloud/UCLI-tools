import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import sandbox_developer as dev, resource_guard, registry


class Contracts(unittest.TestCase):
    def test_fixed_worker_and_registry(self):
        compile(dev.TEST_WORKER,"worker","exec")
        item=registry.describe("ucli.sandbox.python-test")["capabilities"][0]
        self.assertFalse(item["remote_execution_allowed"])
        self.assertEqual(item["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class TestProfile(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.manifest=self.root/"manifest.json"
        self.source=b"import unittest\nfrom helper import number\nclass Fixture(unittest.TestCase):\n def test_value(self):\n  print('private fixture output')\n  self.assertEqual(number(), 7)\n"
        self.model={"schema_version":1,"files":[{"name":"helper.py","sha256":self.write("helper.py",b"def number(): return 7\n")},
              {"name":"test_fixture.py","sha256":self.write("test_fixture.py",self.source)}],
              "test_modules":["test_fixture.py"],"expected_tests":1}
        self.pin=self.save(self.model)

    def write(self,name,raw):
        path=self.root/name
        path.write_bytes(raw)
        path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def save(self,model):
        return self.write("manifest.json",json.dumps(model).encode())

    def invoke(self,pin=None):
        return dev.python_test(str(self.root),str(self.manifest),self.pin if pin is None else pin)

    def test_invalid_selection_and_source_preflight(self):
        with patch.object(resource_guard,"_run_isolated",side_effect=AssertionError("must not execute")):
            for change in ({"expected_tests":0},{"expected_tests":True},{"expected_tests":65},{"test_modules":[]},
                           {"test_modules":["helper.py"]},{"test_modules":["test_fixture.py"]*2},{"test_modules":["test_other.py"]}):
                self.assertFalse(self.invoke(self.save(dict(self.model,**change)))["ok"])
            self.save(self.model)
            self.write("helper.py",b"changed")
            self.assertFalse(self.invoke()["ok"])

    def test_result_refusal_and_no_false_success(self):
        result={"discovery_matches":True,"tests_run":1,"failures":0,"errors":0,"skipped":0,
                "expected_failures":0,"unexpected_successes":0,"successful":True}
        for change,expected in (({},"complete"),({"tests_run":0},"tests-not-passed"),({"skipped":1},"tests-not-passed"),
                                ({"expected_failures":1},"tests-not-passed"),({"successful":False},"tests-not-passed"),
                                ({"tests_run":True},"unavailable-or-refused")):
            with patch.object(dev.lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=("complete",json.dumps(dict(result,**change)).encode())):
                receipt=self.invoke()
            self.assertEqual(receipt["status"],expected)
            self.assertFalse(receipt["test_integrity_independently_verified"])
        with patch.object(dev.lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=("cleanup-unconfirmed",b"private")):
            self.assertEqual(self.invoke()["status"],"cleanup-unconfirmed")

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in resource guard")
    def test_actual_success_and_negative_fixtures(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["tests_run"],1)
        self.assertNotIn("private fixture output",json.dumps(result))
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})
        self.assertEqual(self.invoke(self.save(dict(self.model,expected_tests=2)))["status"],"test-discovery-mismatch")
        for raw,status in (
            (self.source.replace(b"number(), 7",b"number(), 8"),"tests-not-passed"),
            (self.source.replace(b" def test_value",b" @unittest.skip('fixture')\n def test_value"),"tests-not-passed"),
            (b"import unittest\n","test-discovery-mismatch"),
            (b"def broken(:\n","engine-failed")):
            self.model["files"][1]["sha256"]=self.write("test_fixture.py",raw)
            result=self.invoke(self.save(self.model))
            self.assertEqual(result["status"],status,result)


if __name__=="__main__":
    unittest.main()
