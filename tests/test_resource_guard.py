import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from ucli import resource_guard as guard, sandbox_lab as lab, registry
from ucli.cli import main


class ResourceContractTests(unittest.TestCase):
    def test_fixed_unit_and_profile(self):
        unit = "ucli-resource-" + "a"*32 + ".service"
        args = ["/usr/bin/bwrap", "--unshare-net", "--", "/usr/bin/python3", "-I", "-B", "-"]
        cmd = guard._command(unit, args)
        for value in ("--property=MemoryMax=128M", "--property=MemorySwapMax=0",
                      "--property=TasksMax=24", "--property=CPUQuota=50%",
                      "--property=RuntimeMaxSec=20s", "--property=KillMode=control-group",
                      "--property=NoNewPrivileges=yes", "--expand-environment=no",
                      "--property=SendSIGKILL=yes", "--collect",
                      str(guard.SETPRIV), "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs"):
            self.assertIn(value, cmd)
        self.assertEqual(cmd[-len(args):], args)
        self.assertIn(guard.ADMISSION, cmd)
        self.assertEqual(cmd[cmd.index(guard.ADMISSION)-5:cmd.index(guard.ADMISSION)], ["/usr/bin/python3","-I","-B","-S","-c"])
        with self.assertRaises(ValueError):
            guard._command("other.service", args)

    def test_probe_exact_marker_and_privacy(self):
        with patch.object(guard, "_run", return_value=("complete", b"ucli-isolation-probe-v1\n")):
            self.assertTrue(guard.probe()["resource_admission_verified"])
        for status, raw in (("complete", b"unexpected"), ("cleanup-unconfirmed", b"private")):
            with patch.object(guard, "_run", return_value=(status, raw)):
                result = guard.probe()
            self.assertFalse(result["ok"])
            self.assertFalse(result["resource_admission_verified"])
            self.assertNotIn("private", json.dumps(result))
            self.assertFalse(result["hostile_workload_qualified"])

    def test_cleanup_requires_actual_inactive_readback(self):
        unit = "ucli-resource-" + "a"*32 + ".service"
        for text, expected in (
                ("LoadState=not-found\nActiveState=inactive\n", False),
                ("LoadState=not-found\nActiveState=inactive\nControlGroup=\nMainPID=0\nControlPID=0\n", True),
                ("LoadState=not-found\nActiveState=active\nActiveState=inactive\nControlGroup=\nMainPID=0\nControlPID=0\n", False),
                ("LoadState=loaded\nActiveState=inactive\n", False),
                ("LoadState=loaded\nActiveState=inactive\nControlGroup=\nMainPID=0\nControlPID=0\n", True),
                ("LoadState=loaded\nActiveState=active\n", False),
                ("LoadState=not-found\nActiveState=inactive\nMainPID=3\n", False)):
            with patch.object(guard.subprocess, "run", return_value=subprocess.CompletedProcess([],0,text.encode(),b"")):
                self.assertEqual(guard._gone(unit, {}), expected)
        with patch.object(guard, "_gone", side_effect=[False, True]), patch.object(guard.subprocess, "run") as stop:
            self.assertTrue(guard._cleanup(unit, {}))
            self.assertEqual(stop.call_args.args[0], [str(guard.CTL), "--user", "stop", unit])
        with patch.object(guard, "_gone", side_effect=OSError("unavailable")):
            self.assertFalse(guard._cleanup(unit, {}))

    def test_browser_doctor_closed_results(self):
        for raw, expected, ok in (
                (b"nested-userns-available enforced\n", "complete", True),
                (b"uid-map-denied enforced\n", "uid-map-denied", False),
                (b"nested-userns-unavailable unknown\n", "nested-userns-unavailable", False),
                (b"private\n", "unexpected-result", False)):
            with patch.object(lab, "_base", return_value=["bwrap"]), patch.object(lab, "_execute", return_value=("complete", raw)):
                result = lab.browser_doctor()
            self.assertEqual(result["status"], expected)
            self.assertEqual(result["ok"], ok)
            self.assertFalse(result["browser_launch_verified"])
            self.assertNotIn("private", json.dumps(result))

    def test_cli_refusal_and_registry(self):
        out = io.StringIO()
        with patch.object(guard, "probe", return_value=guard._receipt("probe","cleanup-unconfirmed")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["sandbox","guarded-probe"]),1)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        for id in ("ucli.sandbox.guarded-probe","ucli.sandbox.guarded-python","ucli.sandbox.guarded-run","ucli.browser.doctor"):
            entry=registry.describe(id)["capabilities"][0]
            self.assertFalse(entry["remote_execution_allowed"])
            self.assertFalse(entry["mesh"]["production_authorized"])
            self.assertEqual(entry["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "getuid") and os.getuid() != 0,
                     "non-root Linux")
class ResourceLocalTests(unittest.TestCase):
    def test_invalid_input_refused_without_service(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard,"_run",side_effect=AssertionError("execution")):
            path = Path(tmp)/"script"
            path.write_bytes(b"print('synthetic')")
            path.chmod(0o600)
            self.assertFalse(guard.python_reviewed(str(path),"0"*64)["ok"])
            path.chmod(0o644)
            self.assertFalse(guard.python_reviewed(str(path),hashlib.sha256(path.read_bytes()).hexdigest())["ok"])

    def test_guarded_pipeline_requires_valid_plan_and_stops_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"plan"
            data = json.dumps({"schema_version":1,"stdin":"b","stages":["sort-lines","unique-lines","count-lines"]}).encode()
            path.write_bytes(data)
            path.chmod(0o600)
            digest = hashlib.sha256(data).hexdigest()
            with patch.object(guard,"_run",side_effect=[("complete",b"b"),("cleanup-unconfirmed",b"private")]) as run:
                result = guard.pipeline_run(str(path),digest)
            self.assertEqual(run.call_count,2)
            self.assertEqual(result["stages_completed"],1)
            self.assertEqual(result["status"],"cleanup-unconfirmed")
            self.assertNotIn("stdout",result)
            self.assertNotIn("private",json.dumps(result))
            with patch.object(guard,"_run",side_effect=AssertionError("execution")):
                self.assertFalse(guard.pipeline_run(str(path),"0"*64)["ok"])

    def test_guarded_pipeline_deadline_withholds_late_result(self):
        with patch.object(lab,"_load_plan",return_value=(b"x",("count-lines",))), patch.object(guard.time,"monotonic",side_effect=[0,1,21]), patch.object(guard,"_run",return_value=("complete",b"private")):
            result=guard.pipeline_run("unused","a"*64)
        self.assertEqual(result["status"],"timeout")
        self.assertNotIn("stdout",result)

    def test_cleanup_failure_withholds_actual_output(self):
        def run(cmd, **kw):
            kw["stdout"].write(b"private")
            kw["stdout"].flush()
            return subprocess.CompletedProcess(cmd,0)
        with patch.object(guard,"_environment",return_value={}), patch.object(lab,"_base",return_value=["bwrap"]), patch.object(guard,"_gone",return_value=True), patch.object(guard,"_cleanup",return_value=False), patch.object(guard.subprocess,"run",side_effect=run):
            self.assertEqual(guard._run(b"fixture"),("cleanup-unconfirmed",b""))

    def test_output_read_after_cleanup_and_late_limit(self):
        for late, expected in ((b"settled", ("complete", b"initialsettled")),
                               (b"x"*lab.MAX_OUTPUT, ("output-limit", b""))):
            captured = {}
            def run(cmd, **kw):
                captured["stdout"] = kw["stdout"]
                kw["stdout"].write(b"initial")
                kw["stdout"].flush()
                return subprocess.CompletedProcess(cmd,0)
            def cleanup(*args):
                captured["stdout"].write(late)
                captured["stdout"].flush()
                return True
            with patch.object(guard,"_environment",return_value={}), patch.object(lab,"_base",return_value=["bwrap"]), patch.object(guard,"_gone",return_value=True), patch.object(guard,"_cleanup",side_effect=cleanup), patch.object(guard.subprocess,"run",side_effect=run):
                self.assertEqual(guard._run(b"fixture"),expected)

    def test_unit_collision_fails_before_service_launch(self):
        with patch.object(guard,"_environment",return_value={}), patch.object(lab,"_base",return_value=["bwrap"]), patch.object(guard,"_gone",return_value=False), patch.object(guard.subprocess,"run",side_effect=AssertionError("execution")):
            self.assertEqual(guard._run(b"fixture"),("unit-admission-failed",b""))

    def test_timeout_cleanup_and_no_partial_output(self):
        with patch.object(guard,"_environment",return_value={}), patch.object(lab,"_base",return_value=["bwrap"]), patch.object(guard,"_gone",return_value=True), patch.object(guard,"_cleanup",return_value=True) as cleanup, patch.object(guard.subprocess,"run",side_effect=subprocess.TimeoutExpired("fixed",30)):
            self.assertEqual(guard._run(b"fixture"),("timeout",b""))
            cleanup.assert_called_once()


@unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS") == "1",
                     "explicit opt-in disposable user systemd service")
class ResourceRuntimeTests(unittest.TestCase):
    def test_actual_admitted_probe(self):
        self.assertTrue(guard.probe()["ok"])

    def test_actual_guarded_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"script"
            data = b"print('reviewed-fixture')\n"
            path.write_bytes(data)
            path.chmod(0o600)
            result = guard.python_reviewed(str(path),hashlib.sha256(data).hexdigest())
            self.assertTrue(result["ok"],result)
            self.assertEqual(result["stdout"],"reviewed-fixture\n")

    def test_actual_guarded_native_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"plan"
            data = json.dumps({"schema_version":1,"stdin":"b\na\nb\n","stages":["sort-lines","unique-lines","count-lines"]}).encode()
            path.write_bytes(data)
            path.chmod(0o600)
            result=guard.pipeline_run(str(path),hashlib.sha256(data).hexdigest())
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["stages_completed"],3)
        self.assertEqual(result["stdout"].strip(),"2")

    def test_actual_effective_limit_and_umask_refusal(self):
        for original, altered in (("LimitNOFILE=512", "LimitNOFILE=1024"),
                                  ("UMask=0077", "UMask=0022")):
            properties=tuple(altered if p==original else p for p in guard.PROPERTIES)
            with patch.object(guard,"PROPERTIES",properties):
                result=guard._run(b"print('must-not-execute')")
            self.assertEqual(result,("resource-admission-or-engine-refused",b""))

    def test_actual_timeout_and_cleanup(self):
        # Shortened test-only transient service lifetime.
        properties=tuple("RuntimeMaxSec=2s" if p.startswith("RuntimeMaxSec=") else p for p in guard.PROPERTIES)
        start=time.monotonic()
        with patch.object(guard,"PROPERTIES",properties):
            result=guard._run(b"import time; time.sleep(12); print('late')")
        self.assertEqual(result,("engine-failed",b""))
        self.assertLess(time.monotonic()-start,10)

    def test_actual_task_limit(self):
        # Bounded synthetic threads; never exceed 28 attempts.
        script = b"""import threading
event=threading.Event()
threads=[]
try:
    for i in range(28):
        t=threading.Thread(target=event.wait)
        try:
            t.start()
        except RuntimeError:
            break
        threads.append(t)
    assert 12 <= len(threads) < 24
    print('task-limit-observed')
finally:
    event.set()
    for t in threads: t.join()
"""
        self.assertEqual(guard._run(script),("complete",b"task-limit-observed\n"))

    def test_actual_memory_limit(self):
        # Deliberately exceed only the newly verified 128MiB cgroup;
        # do not allocate on the unguarded host.
        status, raw = guard._run(b"buf=bytearray(192*1024*1024); print(len(buf))")
        self.assertEqual(status,"engine-failed")
        self.assertEqual(raw,b"")

    def test_actual_output_limit(self):
        status, raw = guard._run(b"print('x'*1048576)")
        self.assertEqual(status,"output-limit")
        self.assertEqual(raw,b"")

    def test_actual_browser_diagnostic_no_launch(self):
        result=lab.browser_doctor()
        self.assertIn(result["status"],("complete","uid-map-denied","nested-userns-unavailable"))
        self.assertFalse(result["browser_launch_verified"])


if __name__ == "__main__":
    unittest.main()
