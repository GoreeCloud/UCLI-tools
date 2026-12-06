import concurrent.futures
import contextlib
import io
import json
import subprocess
import time
import unittest
from unittest.mock import patch
from ucli import sandbox, sandbox_lifecycle as lifecycle
from ucli.cli import main

def row(num=0,state="active"):
    return {"unit":"ucli-sandbox-%032x.service"%num,"load":"loaded",
            "active":state,"sub":"running","description":"SYNTHETIC PRIVATE ARGV"}

class LifecycleTests(unittest.TestCase):
    def test_counts_and_minimization(self):
        data=json.dumps([row(i,s) for i,s in enumerate(("active","activating","inactive","failed"))])
        self.assertEqual(lifecycle.summarize(data),{"active":1,"transitioning":1,"inactive":1,"failed":1})
        with patch.object(sandbox,"_manager_env",return_value={}),patch.object(sandbox,"_backend_ready",return_value=True),patch.object(lifecycle,"observe",return_value=lifecycle.summarize(data)):
            r=sandbox.monitor()
        self.assertTrue(r["observed"])
        self.assertFalse(r["ok"])
        self.assertNotIn("PRIVATE",json.dumps(r))
        self.assertNotIn("ucli-sandbox-",json.dumps(r))

    def test_bad_schema_denied(self):
        for rows in ({},[{}],[row(),row()],[row(state="unknown")],
                     [{**row(),"unit":"unrelated.service"}],
                     [{**row(),"load":"not-found"}],
                     [row(i) for i in range(129)]):
            with self.assertRaises(ValueError):
                lifecycle.summarize(json.dumps(rows))

    def test_duplicate_fields_and_malformed_json(self):
        for data in ('[{"active":"active","active":"failed"}]', '[', b'\xff'):
            with self.assertRaises(ValueError):
                lifecycle.summarize(data)

    def test_idle_and_unavailable(self):
        with patch.object(sandbox,"_manager_env",return_value={}),patch.object(sandbox,"_backend_ready",return_value=True),patch.object(lifecycle,"observe",return_value=lifecycle.summarize("[]")):
            self.assertTrue(sandbox.monitor()["idle"])
        with patch.object(sandbox,"_backend_ready",return_value=False),patch.object(lifecycle,"observe") as observe:
            self.assertFalse(sandbox.monitor()["observed"])
            observe.assert_not_called()
        with patch.object(sandbox,"_manager_env",return_value={}),patch.object(sandbox,"_backend_ready",return_value=True),patch.object(lifecycle,"observe",side_effect=subprocess.TimeoutExpired("private",3)):
            r=sandbox.monitor()
            self.assertFalse(r["ok"])
            self.assertNotIn("private",json.dumps(r))

    def test_monitor_does_not_execute_or_stop(self):
        with patch.object(sandbox,"_manager_env",return_value={}),patch.object(sandbox,"_backend_ready",return_value=True),patch.object(lifecycle,"observe",return_value=lifecycle.summarize("[]")),patch.object(sandbox,"_execute") as execute,patch.object(sandbox,"_stop") as stop:
            self.assertTrue(sandbox.monitor()["ok"])
            execute.assert_not_called()
            stop.assert_not_called()

    def test_cli_failure(self):
        with patch.object(sandbox,"_backend_ready",return_value=False),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["sandbox","monitor"]),1)

    def test_live_lifecycle(self):
        if not sandbox.status()["available"]:
            self.skipTest("isolation unavailable")
        baseline=sandbox.monitor()
        self.assertTrue(baseline["observed"],baseline)
        if not baseline["idle"]:
            self.skipTest("concurrent sandbox activity; isolated lifecycle test requires idle baseline")
        seen=False
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            future=executor.submit(sandbox._execute,["sleep","3"])
            deadline=time.monotonic()+2.5
            while time.monotonic()<deadline and not future.done():
                r=sandbox.monitor()
                if r.get("counts",{}).get("active",0)>0:
                    seen=True
                    break
                time.sleep(.1)
            result=future.result()
        self.assertTrue(seen,"active sandbox not observed")
        self.assertTrue(result["ok"],result)
        self.assertTrue(sandbox.monitor()["idle"])
