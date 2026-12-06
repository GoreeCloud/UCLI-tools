import os
import unittest
from unittest.mock import patch
from ucli import sandbox

class SandboxTests(unittest.TestCase):
    def test_fixed_profile(self):
        args = sandbox._argv(["--", "true"])
        for flag in ("--unshare-all", "--unshare-user", "--disable-userns",
                     "--clearenv", "--new-session", "--die-with-parent",
                     "--cap-drop", "--remount-ro"):
            self.assertIn(flag, args)
        self.assertNotIn("--share-net", args)
        self.assertNotIn("--bind", args)
        self.assertEqual(args[-1], "/usr/bin/true")

    def test_reject_paths_and_large_args(self):
        for args in ([], ["--"], ["/bin/true"], ["../true"], ["true", "x"*17000]):
            with self.assertRaises(ValueError):
                sandbox._argv(args)

    def test_no_fallback(self):
        with patch("ucli.sandbox._backend_ready", return_value=False), \
             patch("ucli.sandbox.subprocess.Popen") as popen:
            self.assertFalse(sandbox.status()["available"])
            with self.assertRaises(ValueError):
                sandbox.run(["true"])
            popen.assert_not_called()

    def test_failed_probe_denies_execution(self):
        with patch("ucli.sandbox._backend_ready", return_value=True), \
             patch("ucli.sandbox._execute", return_value={"ok": False}) as execute:
            with self.assertRaises(ValueError):
                sandbox.run(["true"])
            execute.assert_called_once()

    def test_live_isolation_and_cleanup(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        with patch.dict(os.environ, {"UCLI_SYNTHETIC_SECRET": "synthetic"}):
            result = sandbox.run(["python3", "-I", "-B", "-c",
                "import os,socket; assert 'UCLI_SYNTHETIC_SECRET' not in os.environ; "
                "assert not os.path.exists('/home'); assert not os.path.exists('/etc'); "
                "assert set(n for _,n in socket.if_nameindex()) == {'lo'}; "
                "open('/tmp/ucli-marker','x').close(); print('ok')"])
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["stdout"], "ok\n")
        self.assertTrue(sandbox.run(["python3", "-I", "-B", "-c",
             "import os; assert not os.path.exists('/tmp/ucli-marker')"])["ok"])
        self.assertFalse(sandbox.run(["false"])["ok"])


    def test_live_output_and_wall_limits(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        result = sandbox.run(["python3", "-I", "-B", "-c", "import os; os.write(1,b'x'*70000)"])
        self.assertTrue(result["output_limit_reached"])
        self.assertFalse(result["ok"])
        self.assertLessEqual(len(result["stdout"]), sandbox.OUTPUT_LIMIT)
        with patch("ucli.sandbox.WALL_SECONDS", 0.25):
            result = sandbox._execute(["sleep", "3"])
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["ok"])
