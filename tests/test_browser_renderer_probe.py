import contextlib
import io
import json
import os
import unittest
from unittest.mock import patch

from ucli import browser_interact as bi, browser_system, browser_guard, registry
from ucli.cli import main


class RendererObservationTests(unittest.TestCase):
    def model(self):
        return {"completed":4,"renderer_observation":{"renderer_count":2,"zero_capabilities":True,
                "no_new_privileges":True,"additional_seccomp_filters":True,"deeper_pid_namespace":True}}

    def test_fixed_fixture_and_limited_receipt(self):
        with patch.object(bi,"_invoke",return_value=("complete",json.dumps(self.model()).encode())) as invoke:
            result=bi.renderer_probe("a"*64)
        invoke.assert_called_once_with(bi.FIXTURE,bi.FIXTURE_STEPS,"a"*64,observe_renderer=True)
        self.assertTrue(result["ok"],result)
        self.assertTrue(result["renderer_controls_observed"])
        self.assertFalse(result["native_sandbox_independently_verified"])
        self.assertFalse(result["hostile_workload_qualified"])
        self.assertEqual(result["renderer_count"],2)
        self.assertNotIn("pid",result)
        self.assertFalse(registry.describe("ucli.browser.renderer-probe")["capabilities"][0]["remote_execution_allowed"])

    def test_invalid_observation_refused(self):
        invalid=[]
        for key,value in (("renderer_count",0),("renderer_count",True),("renderer_count",33),
                          ("zero_capabilities",False),("no_new_privileges",1),
                          ("additional_seccomp_filters",False),("deeper_pid_namespace",False),
                          ("raw_pid",123)):
            model=self.model()
            model["renderer_observation"][key]=value
            invalid.append(model)
        invalid.append(dict(self.model(),completed=3))
        invalid.append(dict(self.model(),completed=True))
        for model in invalid:
            with patch.object(bi,"_invoke",return_value=("complete",json.dumps(model).encode())):
                result=bi.renderer_probe("a"*64)
            self.assertFalse(result["ok"],result)
            self.assertFalse(result["renderer_controls_observed"])
            self.assertNotIn("renderer_count",result)

    def test_cleanup_failure_withholds_observation_and_cli_fails(self):
        with patch.object(bi,"_invoke",return_value=("cleanup-unconfirmed",json.dumps(self.model()).encode())),contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["browser","renderer-probe","a"*64]),1)
        result=json.loads(out.getvalue())
        self.assertFalse(result["renderer_controls_observed"])
        self.assertEqual(result["status"],"cleanup-unconfirmed")
        self.assertNotIn("renderer_count",result)

    @unittest.skipUnless(os.environ.get("UCLI_BROWSER_INTERACT_RUNTIME_TESTS")=="1","opt-in compatible browser")
    def test_actual_renderer_controls(self):
        inv=browser_system.inventory()
        self.assertTrue(inv["ok"],inv)
        result=bi.renderer_probe(inv["runtime_sha256"])
        self.assertTrue(result["ok"],result)
        self.assertTrue(result["renderer_controls_observed"])
        self.assertTrue(result["additional_seccomp_filters"])
        self.assertTrue(result["deeper_pid_namespace"])
        self.assertFalse(result["native_sandbox_independently_verified"])


if __name__=="__main__":
    unittest.main()
