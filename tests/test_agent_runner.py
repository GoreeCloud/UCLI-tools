import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import agent_runner as ar, resource_guard, sandbox_workspace, registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CatalogTests(unittest.TestCase):
    def test_fixed_capabilities(self):
        result=ar.inventory()
        self.assertEqual(set(result["capabilities"]),{"ucli.sandbox.guarded-run","ucli.sandbox.workspace-run","ucli.browser.guarded-render"})
        self.assertFalse(result["autonomous_execution"])
        self.assertFalse(result["identity_verified"])
        for name in ("agent-inventory","agent-plan","agent-run"):
            item=registry.describe("ucli.sandbox."+name)["capabilities"][0]
            self.assertFalse(item["remote_execution_allowed"])
            self.assertEqual(item["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.plan=self.root/"agent.json"
        self.admission=self.root/"admission.json"
        self.raw=b"a\nb\n"
        pipeline=self.write(self.root/"pipe.json",{"schema_version":1,"stdin":"b\na\n","stages":["sort-lines"]})
        source=self.write(self.root/"input.txt",b"b\na\n")
        workspace=self.write(self.root/"work.json",{"schema_version":1,"files":[{"name":"input.txt","sha256":source}],
            "steps":[{"operation":"sort-lines","inputs":["input.txt"],"output":"result.txt"}],"result":"result.txt"})
        self.jobs=[{"capability":"ucli.sandbox.guarded-run","plan":"pipe.json","plan_sha256":pipeline,"result_sha256":sha(self.raw)},
                   {"capability":"ucli.sandbox.workspace-run","plan":"work.json","plan_sha256":workspace,"result_sha256":sha(self.raw)}]
        self.pin=self.write(self.plan,{"schema_version":1,"jobs":self.jobs})
        self.approval={"schema_version":1,"plan_sha256":self.pin,"capabilities":sorted(ar.CLI_CAPABILITIES),"max_launches":2,"execution_seconds":30}
        self.apin=self.write(self.admission,self.approval)

    def write(self,path,data):
        raw=data if isinstance(data,bytes) else json.dumps(data).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def invoke(self,pin=None,apin=None):
        return ar.run(str(self.root),str(self.plan),self.pin if pin is None else pin,
                      str(self.admission),self.apin if apin is None else apin)

    def test_preview_no_execution(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            result=ar.preview(str(self.root),str(self.plan),self.pin)
        self.assertTrue(result["ok"],result)
        self.assertFalse(result["executed"])
        self.assertEqual(result["launches"],2)
        self.assertEqual(result["input_bytes"],8)

    def test_approval_scope_and_digest(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke(apin="0"*64)["ok"])
            for change in ({"plan_sha256":"0"*64},{"capabilities":["ucli.sandbox.guarded-run"]},
                           {"capabilities":sorted(ar.CLI_CAPABILITIES)+["ucli.browser.interact"]},
                           {"max_launches":1},{"execution_seconds":True},{"execution_seconds":61}):
                pin=self.write(self.admission,dict(self.approval,**change))
                self.assertFalse(self.invoke(apin=pin)["ok"])
            self.write(self.admission,self.approval)
            self.admission.chmod(0o644)
            self.assertFalse(self.invoke()["ok"])

    def test_unadmitted_and_path_traversal(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            for change in ({"capability":"ucli.sandbox.guarded-python"},{"capability":"ucli.sandbox.agent-run"},
                           {"capability":"ucli.sandbox.workspace-export"},{"plan":"../pipe.json"},
                           {"plan_sha256":"0"*64}):
                pin=self.write(self.plan,{"schema_version":1,"jobs":[dict(self.jobs[0],**change)]})
                self.assertFalse(self.invoke(pin=pin)["ok"])

    def test_full_preflight_before_any_execution(self):
        self.write(self.root/"input.txt",b"changed")
        with patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke()["ok"])

    def test_budget_refusal(self):
        with patch.object(ar,"MAX_LAUNCHES",1),patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke()["ok"])
        with patch.object(ar,"MAX_INPUT_BYTES",7),patch.object(ar,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke()["ok"])

    def test_success_witness(self):
        with patch.object(ar,"_execute",return_value=("complete",self.raw)) as execute:
            result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(execute.call_count,2)
        self.assertEqual(result["jobs_completed"],2)
        witness=result["witness"]
        canonical=json.dumps(witness,sort_keys=True,separators=(",",":")).encode("ascii")
        self.assertEqual(result["witness_sha256"],sha(b"ucli-agent-witness-v1\0"+canonical))
        self.assertNotIn("stdout",result)
        self.assertEqual(witness["jobs"][1]["result_sha256"],sha(self.raw))
        self.assertFalse(result["admission_signature_verified"])

    def test_failure_stops_no_partial_witness(self):
        for status,raw in (("complete",b"wrong"),("cleanup-unconfirmed",b"private"),("timeout",b"")):
            with patch.object(ar,"_execute",return_value=(status,raw)) as execute:
                result=self.invoke()
            self.assertFalse(result["ok"])
            self.assertEqual(execute.call_count,1)
            self.assertEqual(result["failed_job"],1)
            self.assertNotIn("witness",result)

    def test_later_failure_withholds_earlier_evidence(self):
        with patch.object(ar,"_execute",side_effect=[("complete",self.raw),("complete",b"wrong")]):
            result=self.invoke()
        self.assertEqual(result["jobs_completed"],1)
        self.assertEqual(result["status"],"result-mismatch")
        self.assertNotIn("witness",result)

    def test_deadline_before_launch(self):
        jobs,_,_=ar._load(str(self.root),str(self.plan),self.pin)
        with patch.object(ar,"_remaining",return_value=0),patch.object(resource_guard,"_run",side_effect=AssertionError("must not execute")):
            self.assertEqual(ar._execute(jobs[0],0),("timeout",b""))
        with patch.object(ar,"_remaining",return_value=0),patch.object(sandbox_workspace,"_execute",side_effect=AssertionError("must not execute")):
            self.assertEqual(ar._execute(jobs[1],0),("timeout",b""))

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in real resource guard")
    def test_actual_mixed_workflow(self):
        before={p.name:p.read_bytes() for p in self.root.iterdir()}
        result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["jobs_completed"],2)
        self.assertEqual(result["witness"]["jobs"][0]["result_sha256"],sha(self.raw))
        self.assertEqual(result["witness"]["jobs"][1]["result_sha256"],sha(self.raw))
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})


if __name__=="__main__":
    unittest.main()
