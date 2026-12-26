import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import browser_inspect as bi, browser_system, browser_guard, registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


HTML = b'<html><body><h1 id="title">private-content</h1><img src="x"><img alt=""><button id="duplicate">A</button><button id="duplicate">B</button></body></html>'


class SnapshotTests(unittest.TestCase):
    def test_structural_metadata(self):
        s=bi._snapshot(HTML)
        self.assertEqual(s.counts["h1"],1)
        self.assertEqual(s.counts["button"],2)
        self.assertEqual(s.ids["duplicate"],2)
        self.assertEqual(s.images_without_alt,1)
        self.assertEqual(s.nodes,7)

    def test_budgets(self):
        with patch.object(bi,"MAX_NODES",2):
            with self.assertRaises(ValueError):
                bi._snapshot(HTML)
        with patch.object(bi,"MAX_IDS",1):
            with self.assertRaises(ValueError):
                bi._snapshot(HTML)
        for raw in (b"",b"not HTML",b"\xff"):
            with self.assertRaises(ValueError):
                bi._snapshot(raw)

    def test_inspector_omits_payload(self):
        with patch.object(bi,"_observation",return_value=("complete",bi._snapshot(HTML),sha(HTML))):
            result=bi.inspect("unused","a"*64,"b"*64)
        self.assertTrue(result["ok"])
        self.assertEqual(result["duplicate_supported_ids"],1)
        self.assertEqual(result["images_without_alt_attribute"],1)
        self.assertNotIn("private-content",json.dumps(result))
        self.assertNotIn("duplicate\"",json.dumps(result))
        self.assertFalse(result["accessibility_certified"])
        self.assertFalse(result["live_interaction_supported"])

    def test_registry(self):
        for command in ("inspect","automate"):
            item=registry.describe("ucli.browser."+command)["capabilities"][0]
            self.assertFalse(item["remote_execution_allowed"])
            self.assertEqual(item["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux fixture")
class AutomationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.html=self.root/"page.html"
        self.html.write_bytes(HTML)
        self.html.chmod(0o600)
        self.plan=self.root/"plan.json"
        self.steps=[{"operation":"assert-tag-count","target":"button","expected_count":2},
                    {"operation":"assert-id-count","target":"title","expected_count":1}]

    def write_plan(self,steps):
        raw=json.dumps({"schema_version":1,"steps":steps}).encode()
        self.plan.write_bytes(raw)
        self.plan.chmod(0o600)
        return sha(raw)

    def invoke(self,pin):
        return bi.automate(str(self.html),sha(self.html.read_bytes()),"a"*64,str(self.plan),pin)

    def test_success_and_first_failure(self):
        pin=self.write_plan(self.steps)
        with patch.object(bi,"_observation",return_value=("complete",bi._snapshot(HTML),sha(HTML))) as observe:
            result=self.invoke(pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["steps_completed"],2)
        observe.assert_called_once()
        steps=self.steps+[{"operation":"assert-id-count","target":"absent","expected_count":1}]
        pin=self.write_plan(steps)
        with patch.object(bi,"_observation",return_value=("complete",bi._snapshot(HTML),sha(HTML))):
            result=self.invoke(pin)
        self.assertEqual(result["status"],"assertion-failed")
        self.assertEqual(result["failed_step"],3)
        self.assertEqual(result["steps_completed"],2)
        self.assertNotIn("absent",json.dumps(result))
        self.assertNotIn("dom_sha256",result)

    def test_invalid_plan_before_execution(self):
        for steps in ([],self.steps*9,[{"operation":"click","target":"title","expected_count":1}],
                      [{"operation":"assert-id-count","target":"#title","expected_count":1}],
                      [{"operation":"assert-tag-count","target":"button","expected_count":True}]):
            pin=self.write_plan(steps)
            with patch.object(bi,"_observation",side_effect=AssertionError("must not execute")):
                self.assertFalse(self.invoke(pin)["ok"])
        pin=self.write_plan(self.steps)
        with patch.object(bi,"_observation",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke("0"*64)["ok"])
            self.plan.chmod(0o644)
            self.assertFalse(self.invoke(pin)["ok"])
        raw=b'{"schema_version":1,"schema_version":1,"steps":[]}'
        self.plan.write_bytes(raw)
        self.plan.chmod(0o600)
        with patch.object(bi,"_observation",side_effect=AssertionError("must not execute")):
            self.assertFalse(self.invoke(sha(raw))["ok"])

    def test_guard_failure_withholds_results(self):
        pin=self.write_plan(self.steps)
        with patch.object(browser_guard,"fixture",return_value={"ok":False,"status":"cleanup-unconfirmed"}),patch.object(browser_guard,"_run",side_effect=AssertionError("must not execute")):
            result=self.invoke(pin)
        self.assertEqual(result["status"],"cleanup-unconfirmed")
        self.assertEqual(result["steps_completed"],0)

    @unittest.skipUnless(os.environ.get("UCLI_BROWSER_GUARD_RUNTIME_TESTS")=="1","opt-in compatible browser")
    def test_actual_inspect_and_automate(self):
        runtime=browser_system.inventory()
        self.assertTrue(runtime["ok"],runtime)
        pin=runtime["runtime_sha256"]
        raw=b'<html><body><h1 id="title">pending</h1><script>const e=document.createElement("button");e.id="dynamic";document.body.append(e);</script></body></html>'
        self.html.write_bytes(raw)
        result=bi.inspect(str(self.html),sha(raw),pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["tag_counts"]["button"],1)
        plan_pin=self.write_plan([{"operation":"assert-id-count","target":"dynamic","expected_count":1},{"operation":"assert-tag-count","target":"button","expected_count":1}])
        result=bi.automate(str(self.html),sha(raw),pin,str(self.plan),plan_pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["steps_completed"],2)


if __name__=="__main__":
    unittest.main()
