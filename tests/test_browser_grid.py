import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import browser_grid as grid, agent_runner, browser_system, registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


class CatalogTests(unittest.TestCase):
    def test_inventory_is_local(self):
        item=grid.inventory()
        self.assertEqual(item["max_concurrency_per_invocation"],1)
        self.assertFalse(item["host_wide_concurrency_enforced"])
        self.assertFalse(item["remote_dispatch_allowed"])
        self.assertFalse(item["persistent_queue"])
        for name in ("grid-inventory","grid-plan","grid-run"):
            entry=registry.describe("ucli.browser."+name)["capabilities"][0]
            self.assertFalse(entry["remote_execution_allowed"])
            self.assertEqual(entry["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class QueueTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.manifest=self.root/"grid.json"
        self.approval=self.root/"approval.json"
        self.runtime="a"*64
        self.dom={}
        self.configure()

    def write(self,path,data):
        raw=data if isinstance(data,bytes) else json.dumps(data).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def configure(self):
        self.jobs=[]
        for name,priority,deps in (("later",9,["first"]),("independent",5,[]),("first",1,[])):
            html=('<p id="marker">'+name+'</p>').encode()
            self.dom[name]=b'<html><head></head><body>'+html+b'</body></html>\n'
            self.jobs.append({"id":name,"priority":priority,"depends_on":deps,"html":name+".html",
                              "html_sha256":self.write(self.root/(name+".html"),html),"result_sha256":sha(self.dom[name])})
        self.model={"schema_version":1,"browser_sha256":self.runtime,"jobs":self.jobs}
        self.pin=self.write(self.manifest,self.model)
        self.admission={"schema_version":1,"manifest_sha256":self.pin,"browser_sha256":self.runtime,
                        "max_jobs":3,"max_launches":6,"max_concurrency":1,"execution_seconds":120}
        self.apin=self.write(self.approval,self.admission)

    def invoke(self,pin=None,apin=None):
        return grid.run(str(self.root),str(self.manifest),self.pin if pin is None else pin,
                        str(self.approval),self.apin if apin is None else apin)

    def test_dependency_priority_order_and_stable_ties(self):
        with patch.object(agent_runner,"_execute",side_effect=AssertionError("must not execute")),patch.object(browser_system,"_verify",side_effect=AssertionError("must not fingerprint")):
            result=grid.preview(str(self.root),str(self.manifest),self.pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["ordered_job_ids"],["independent","first","later"])
        self.assertEqual(result["launches"],6)
        self.assertFalse(result["executed"])
        self.assertEqual([j["id"] for j in grid._order([dict(j,priority=1,depends_on=[]) for j in self.jobs])],
                         ["later","independent","first"])

    def test_invalid_graph_and_jobs_refused(self):
        invalid=[
            [dict(self.jobs[0],depends_on=["missing"]),*self.jobs[1:]],
            [*self.jobs[:2],dict(self.jobs[2],depends_on=["later"])],
            [dict(self.jobs[0],depends_on=["later"]),*self.jobs[1:]],
            [dict(self.jobs[0],depends_on=["first","first"]),*self.jobs[1:]],
            [dict(self.jobs[0],priority=True),*self.jobs[1:]],
            [dict(self.jobs[0],html="../page.html"),*self.jobs[1:]],
            [dict(self.jobs[0],id="first"),*self.jobs[1:]],
            self.jobs*2,
        ]
        with patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            for jobs in invalid:
                pin=self.write(self.manifest,dict(self.model,jobs=jobs))
                self.assertFalse(self.invoke(pin=pin)["ok"])

    def test_admission_and_budget_refusal(self):
        with patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            self.assertFalse(self.invoke(apin="0"*64)["ok"])
            for change in ({"manifest_sha256":"0"*64},{"browser_sha256":"0"*64},{"max_jobs":2},
                           {"max_launches":5},{"max_concurrency":2},{"execution_seconds":121},
                           {"max_concurrency":True}):
                pin=self.write(self.approval,dict(self.admission,**change))
                self.assertFalse(self.invoke(apin=pin)["ok"])

    def test_later_input_change_refused_before_any_execution(self):
        self.write(self.root/"later.html",b"changed")
        with patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")),patch.object(browser_system,"_verify",side_effect=AssertionError("no runtime read")):
            self.assertFalse(self.invoke()["ok"])

    def test_total_input_budget(self):
        with patch.object(grid,"MAX_BYTES",1),patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")):
            self.assertFalse(self.invoke()["ok"])

    def test_runtime_mismatch_refused_before_any_execution(self):
        with patch.object(browser_system,"_verify",side_effect=ValueError("runtime mismatch")),patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")):
            self.assertFalse(self.invoke()["ok"])

    def test_success_digest_witness_and_order(self):
        raw=[self.dom[n] for n in ("independent","first","later")]
        with patch.object(browser_system,"_verify"),patch.object(agent_runner,"_execute",side_effect=[("complete",r) for r in raw]) as execute:
            result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(execute.call_count,3)
        self.assertEqual(result["jobs_completed"],3)
        self.assertEqual(result["launches"],6)
        self.assertEqual([j["id"] for j in result["witness"]["jobs"]],["independent","first","later"])
        canonical=json.dumps(result["witness"],sort_keys=True,separators=(",",":")).encode("ascii")
        self.assertEqual(result["witness_sha256"],sha(b"ucli-grid-witness-v1\0"+canonical))
        self.assertNotIn("<html>",json.dumps(result))

    def test_failure_withholds_witness_and_later_jobs(self):
        for status,raw in (("complete",b"wrong"),("cleanup-unconfirmed",b"private"),("timeout",b"")):
            with patch.object(browser_system,"_verify"),patch.object(agent_runner,"_execute",side_effect=[("complete",self.dom["independent"]),(status,raw)]) as execute:
                result=self.invoke()
            self.assertFalse(result["ok"])
            self.assertEqual(result["failed_job_id"],"first")
            self.assertEqual(result["jobs_completed"],1)
            self.assertEqual(execute.call_count,2)
            self.assertNotIn("witness",result)

    def test_expiry_before_dispatch(self):
        with patch.object(browser_system,"_verify"),patch.object(grid.time,"monotonic",side_effect=[0,121]),patch.object(agent_runner,"_execute",side_effect=AssertionError("no execution")):
            result=self.invoke()
        self.assertEqual(result["status"],"timeout")
        self.assertEqual(result["jobs_completed"],0)

    @unittest.skipUnless(os.environ.get("UCLI_BROWSER_GRID_RUNTIME_TESTS")=="1","opt-in compatible browser")
    def test_actual_queue(self):
        inv=browser_system.inventory()
        self.assertTrue(inv["ok"],inv)
        self.runtime=inv["runtime_sha256"]
        self.configure()
        original={p.name:p.read_bytes() for p in self.root.iterdir()}
        result=self.invoke()
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["launches"],6)
        self.assertEqual([j["id"] for j in result["witness"]["jobs"]],["independent","first","later"])
        self.assertEqual(original,{p.name:p.read_bytes() for p in self.root.iterdir()})


if __name__=="__main__":
    unittest.main()
