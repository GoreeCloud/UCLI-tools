import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import agent_runner as ar, browser_guard as bg, browser_system, resource_guard, sandbox_lab as lab


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


FIXTURE_MARKER = b'<p id="result">ucli-render-verified</p>'
HTML = b'<p id="marker">agent-browser-verified</p>'
DOM = b'<html><head></head><body><p id="marker">agent-browser-verified</p></body></html>\n'


class DeadlineTests(unittest.TestCase):
    def test_expired_browser_deadline_no_launch(self):
        with patch.object(browser_system,"_verify") as verify, patch.object(lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",side_effect=AssertionError("must not launch")),patch.object(bg.time,"monotonic",return_value=10):
            self.assertEqual(bg._run(HTML,"a"*64,deadline=9),("timeout",b""))
        self.assertEqual(verify.call_count,2)

    def test_browser_timeout_bounded_and_drift_refused(self):
        with patch.object(browser_system,"_verify"),patch.object(lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=("complete",DOM)) as run,patch.object(bg.time,"monotonic",return_value=10):
            self.assertEqual(bg._run(HTML,"a"*64,deadline=17),("complete",DOM))
        self.assertEqual(run.call_args.kwargs,{"timeout":7,"profile":"browserguard-v2"})
        with patch.object(browser_system,"_verify",side_effect=[None,ValueError("runtime drift")]),patch.object(lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=("complete",DOM)),patch.object(bg.time,"monotonic",return_value=10):
            with self.assertRaises(ValueError):
                bg._run(HTML,"a"*64,deadline=17)


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class BrowserAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.plan=self.root/"agent.json"
        self.approval=self.root/"approval.json"
        self.runtime="a"*64
        self.configure()

    def write(self,path,data):
        raw=data if isinstance(data,bytes) else json.dumps(data).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def configure(self):
        html=self.write(self.root/"page.html",HTML)
        browser=self.write(self.root/"browser.json",{"schema_version":1,"html":"page.html","html_sha256":html,"browser_sha256":self.runtime})
        pipe=self.write(self.root/"pipe.json",{"schema_version":1,"stdin":"b\na\n","stages":["sort-lines"]})
        self.jobs=[{"capability":"ucli.sandbox.guarded-run","plan":"pipe.json","plan_sha256":pipe,"result_sha256":sha(b"a\nb\n")},
                   {"capability":ar.BROWSER_CAPABILITY,"plan":"browser.json","plan_sha256":browser,"result_sha256":sha(DOM)}]
        self.pin=self.write(self.plan,{"schema_version":2,"jobs":self.jobs})
        self.admission={"schema_version":2,"plan_sha256":self.pin,"capabilities":sorted(j["capability"] for j in self.jobs),"max_launches":3,"execution_seconds":60,"max_browser_launches":2,"browser_sha256":self.runtime}
        self.apin=self.write(self.approval,self.admission)

    def invoke(self,pin=None,apin=None):
        return ar.run(str(self.root),str(self.plan),self.pin if pin is None else pin,str(self.approval),self.apin if apin is None else apin)

    def test_preview_counts_fixture_and_render(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            result=ar.preview(str(self.root),str(self.plan),self.pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["browser_launches"],2)
        self.assertEqual(result["launches"],3)
        self.assertEqual(result["input_bytes"],len(HTML)+4)

    def test_v1_cannot_admit_browser_and_multiple_jobs_refused(self):
        for model in ({"schema_version":1,"jobs":self.jobs},{"schema_version":2,"jobs":[self.jobs[0]]},
                      {"schema_version":2,"jobs":self.jobs+[self.jobs[1]]}):
            pin=self.write(self.plan,model)
            with patch.object(ar,"_execute",side_effect=AssertionError("no execution")):
                self.assertFalse(self.invoke(pin=pin)["ok"])

    def test_browser_approval_is_exact(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            for change in ({"schema_version":1},{"browser_sha256":"0"*64},{"max_browser_launches":1},
                           {"max_browser_launches":True},{"max_launches":2}):
                apin=self.write(self.approval,dict(self.admission,**change))
                self.assertFalse(self.invoke(apin=apin)["ok"])

    def test_browser_input_and_runtime_preflight_before_cli(self):
        with patch.object(ar,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=ValueError("runtime mismatch")) as verify:
            self.assertFalse(self.invoke()["ok"])
            verify.assert_called_once_with(self.runtime)
        self.write(self.root/"page.html",b"changed")
        with patch.object(ar,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            self.assertFalse(self.invoke()["ok"])

    def test_fixture_failure_prevents_render(self):
        jobs,_,_=ar._load(str(self.root),str(self.plan),self.pin)
        for status,raw in (("cleanup-unconfirmed",b"private"),("complete",b"wrong")):
            with patch.object(ar,"_remaining",return_value=20),patch.object(bg,"_run",return_value=(status,raw)) as run:
                self.assertNotEqual(ar._execute(jobs[1],100)[0],"complete")
                self.assertEqual(run.call_count,1)
        with patch.object(ar,"_remaining",side_effect=[20,0]),patch.object(bg,"_run",return_value=("complete",FIXTURE_MARKER)) as run:
            self.assertEqual(ar._execute(jobs[1],100),("timeout",b""))
            self.assertEqual(run.call_count,1)

    def test_v2_witness_and_failure_withholding(self):
        with patch.object(browser_system,"_verify"),patch.object(ar,"_execute",side_effect=[("complete",b"a\nb\n"),("complete",DOM)]):
            result=self.invoke()
        self.assertTrue(result["ok"],result)
        witness=result["witness"]
        self.assertEqual(witness["schema_version"],2)
        self.assertEqual(witness["browser_sha256"],self.runtime)
        self.assertEqual(witness["browser_launches"],2)
        self.assertEqual(witness["browser_resource_profile"],"browserguard-v2")
        canonical=json.dumps(witness,sort_keys=True,separators=(",",":")).encode("ascii")
        self.assertEqual(result["witness_sha256"],sha(b"ucli-agent-witness-v2\0"+canonical))
        self.assertNotIn("agent-browser-verified",json.dumps(result))
        with patch.object(browser_system,"_verify"),patch.object(ar,"_execute",side_effect=[("complete",b"a\nb\n"),("complete",b"wrong")]):
            result=self.invoke()
        self.assertEqual(result["status"],"result-mismatch")
        self.assertEqual(result["jobs_completed"],1)
        self.assertNotIn("witness",result)

    @unittest.skipUnless(os.environ.get("UCLI_AGENT_BROWSER_RUNTIME_TESTS")=="1","opt-in compatible browser and resource guard")
    def test_actual_mixed_browser_workflow(self):
        inventory=browser_system.inventory()
        self.assertTrue(inventory["ok"],inventory)
        self.runtime=inventory["runtime_sha256"]
        self.configure()
        original={p.name:p.read_bytes() for p in self.root.iterdir()}
        result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["jobs_completed"],2)
        self.assertEqual(result["witness"]["jobs"][1]["result_sha256"],sha(DOM))
        self.assertEqual(result["witness"]["browser_launches"],2)
        self.assertEqual(original,{p.name:p.read_bytes() for p in self.root.iterdir()})


if __name__=="__main__":
    unittest.main()
