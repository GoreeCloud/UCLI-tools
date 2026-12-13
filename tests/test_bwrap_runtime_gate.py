import subprocess
import unittest
from unittest.mock import MagicMock, patch

from ucli import sandbox_lab as lab, resource_guard as guard, crypto_native as native


class RuntimeVersionTests(unittest.TestCase):
    def invoke(self, raw, *, code=0, stderr=b"", drift=False, error=None):
        binary=MagicMock()
        binary.__str__.return_value="/usr/bin/bwrap"
        binary.parents=()
        def run(args,**kw):
            self.assertEqual(args,["/usr/bin/bwrap","--version"])
            self.assertEqual(kw["timeout"],3)
            self.assertEqual(kw["env"]["LC_ALL"],"C")
            if error:
                raise error
            kw["stdout"].write(raw)
            kw["stderr"].write(stderr)
            return subprocess.CompletedProcess(args,code)
        with patch.object(lab.sys,"platform","linux"),patch.object(lab.os,"getuid",return_value=1000,create=True),patch.object(lab,"BWRAP",binary),patch.object(lab,"_trusted_binary"),patch.object(lab,"_identity",side_effect=[(1,),(2,) if drift else (1,)]),patch.object(lab.subprocess,"run",side_effect=run):
            lab._require_bwrap()

    def test_exact_stable_version_floor(self):
        for raw in (b"bubblewrap 0.12.0\n",b"bubblewrap 0.13.1\n",b"bubblewrap 1.0.0\n"):
            self.invoke(raw)
        for raw in (b"bubblewrap 0.10.0\n",b"bubblewrap 0.11.9\n",b"bubblewrap 0.12.0-rc1\n",
                    b"bubblewrap 0.012.0\n",b"bubblewrap 0.12.0\nextra\n",b"0.12.0\n",b"x"*65,b""):
            with self.assertRaises(lab.RuntimeVersionRefused):
                self.invoke(raw)

    def test_error_stderr_and_drift_fail_closed(self):
        for options in ({"code":1},{"stderr":b"warning"},{"drift":True},
                        {"error":subprocess.TimeoutExpired("version",3)}):
            with self.assertRaises(lab.RuntimeVersionRefused):
                self.invoke(b"bubblewrap 0.12.0\n",**options)

    def test_untrusted_runtime_does_not_run_version_command(self):
        with patch.object(lab.sys,"platform","linux"),patch.object(lab.os,"getuid",return_value=1000,create=True),patch.object(lab,"_trusted_binary",side_effect=ValueError("untrusted")),patch.object(lab.subprocess,"run",side_effect=AssertionError("must not run")):
            with self.assertRaises(lab.RuntimeVersionRefused):
                lab._require_bwrap()

    def test_refusal_blocks_all_execution_profiles(self):
        with patch.object(lab.sys,"platform","linux"),patch.object(lab.os,"getuid",return_value=1000,create=True),patch.object(lab,"_require_bwrap",side_effect=lab.RuntimeVersionRefused("private")),patch.object(lab,"_execute",side_effect=AssertionError("must not execute")),patch.object(guard,"_run_isolated",side_effect=AssertionError("must not execute")),patch.object(native,"_trusted",return_value=True),patch.object(native.subprocess,"Popen",side_effect=AssertionError("must not execute")):
            for result in (lab.probe(),guard.probe()):
                self.assertFalse(result["ok"])
                self.assertEqual(result["status"],"runtime-version-refused")
                self.assertEqual(result["minimum_bubblewrap_version"],"0.12.0")
            self.assertFalse(lab.browser_doctor()["ok"])
            self.assertEqual(native._query("openssh-kex"),(None,"runtime-version-refused"))


if __name__=="__main__":
    unittest.main()
