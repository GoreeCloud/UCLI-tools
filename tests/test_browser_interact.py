import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import browser_interact as bi, browser_guard, browser_system, registry, sandbox_lab


class Contracts(unittest.TestCase):
    def test_fixed_worker_and_registry(self):
        compile(bi.WORKER,"worker","exec")
        self.assertIn("--remote-debugging-pipe",bi.WORKER)
        self.assertNotIn("--remote-debugging-port",bi.WORKER)
        self.assertNotIn("--no-sandbox",bi.WORKER)
        for name in ("interactive-fixture","interact"):
            item=registry.describe("ucli.browser."+name)["capabilities"][0]
            self.assertFalse(item["remote_execution_allowed"])
            self.assertEqual(item["mesh"]["state"],"required-unqualified")

    def test_plan_strict(self):
        self.assertEqual(bi._steps({"schema_version":1,"steps":bi.FIXTURE_STEPS}),bi.FIXTURE_STEPS)
        for steps in ([],bi.FIXTURE_STEPS*4,[{"operation":"eval","target":"entry","text":"x"}],
                      [{"operation":"click-button","target":"#entry"}],
                      [{"operation":"click-button","target":"entry","text":"x"}],
                      [{"operation":"fill-text","target":"entry","text":"x"*513}],
                      [{"operation":"fill-text","target":"entry","text":"a\nb"}]):
            with self.assertRaises(ValueError):
                bi._steps({"schema_version":1,"steps":steps})

    def test_response_limits_and_no_payload(self):
        with patch.object(browser_system,"_verify") as verify,patch.object(sandbox_lab,"_base",return_value=["bwrap"]),patch.object(browser_guard,"_execute",return_value=("complete",b'{"completed":4}')) as run:
            result=bi.fixture("a"*64)
        self.assertTrue(result["ok"],result)
        self.assertEqual(verify.call_count,2)
        self.assertFalse(result["network_endpoint_exposed"])
        self.assertFalse(result["trusted_input_events"])
        args,data=run.call_args.args
        self.assertIn(bi.WORKER,args)
        self.assertNotIn("--no-sandbox",args)
        self.assertEqual(json.loads(data)["steps"],bi.FIXTURE_STEPS)
        self.assertNotIn("ucli-interactive-verified",json.dumps(result))
        for status,raw in (("cleanup-unconfirmed",b'{"completed":4}'),("complete",b'{"completed":true}'),("complete",b'{"completed":5}'),("complete",b'{"completed":4,"text":"private"}')):
            with patch.object(browser_system,"_verify"),patch.object(sandbox_lab,"_base",return_value=["bwrap"]),patch.object(browser_guard,"_execute",return_value=(status,raw)):
                self.assertFalse(bi.fixture("a"*64)["ok"])


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class LocalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.html=self.root/"page.html"
        self.plan=self.root/"plan.json"
        self.html_pin=self.write(self.html,bi.FIXTURE)

    def write(self,path,raw):
        path.write_bytes(raw)
        path.chmod(0o600)
        return hashlib.sha256(raw).hexdigest()

    def invoke(self,steps,runtime="a"*64):
        pin=self.write(self.plan,json.dumps({"schema_version":1,"steps":steps}).encode())
        return bi.interact(str(self.html),self.html_pin,runtime,str(self.plan),pin)

    def test_refuse_invalid_plan_before_fixture(self):
        with patch.object(bi,"fixture",side_effect=AssertionError("must not execute")):
            result=self.invoke([{"operation":"navigate","target":"entry","text":"https://example.com"}])
        self.assertFalse(result["ok"])

    def test_failure_stops_and_suppresses_text(self):
        with patch.object(bi,"fixture",return_value={"ok":True}),patch.object(bi,"_execute",return_value=("action-failed",1)):
            result=self.invoke(bi.FIXTURE_STEPS)
        self.assertEqual(result["status"],"action-failed")
        self.assertEqual(result["steps_completed"],1)
        self.assertNotIn("ucli-interactive-verified",json.dumps(result))

    @unittest.skipUnless(os.environ.get("UCLI_BROWSER_INTERACT_RUNTIME_TESTS")=="1","compatible browser opt-in")
    def test_actual_interaction(self):
        inv=browser_system.inventory()
        self.assertTrue(inv["ok"],inv)
        pin=inv["runtime_sha256"]
        result=self.invoke(bi.FIXTURE_STEPS,pin)
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["steps_completed"],4)
        # Literal quotes and JS-looking text remain data, not executable source.
        text='quote " and ); throw 1; //'
        steps=[{"operation":"fill-text","target":"entry","text":text},
               {"operation":"click-button","target":"apply"},
               {"operation":"assert-text","target":"result","text":text},
               {"operation":"assert-text","target":"result","text":"wrong"}]
        result=self.invoke(steps,pin)
        self.assertEqual(result["status"],"action-failed",result)
        self.assertEqual(result["steps_completed"],3)
        self.assertNotIn(text,json.dumps(result))
        self.html_pin=self.write(self.html,b'<input id="entry" type="password">')
        result=self.invoke([{"operation":"fill-text","target":"entry","text":"synthetic"}],pin)
        self.assertEqual(result["status"],"action-failed",result)
        self.assertEqual(result["steps_completed"],0)


if __name__=="__main__":
    unittest.main()
