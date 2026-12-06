"""Bounded synthetic lifecycle recovery qualification, no production workload."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from ucli import sandbox

class SandboxRecoveryTests(unittest.TestCase):
    def setUp(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")

    def test_literal_argument_roundtrip(self):
        args=["%n","%h","%%","$HOME","${HOME}","space with tabs\t","line\nbreak","",'"quoted"']
        result=sandbox.run(["python3","-I","-B","-c",
                            "import json,sys; print(json.dumps(sys.argv[1:]))",*args])
        self.assertTrue(result["ok"],result)
        self.assertEqual(json.loads(result["stdout"]),args)

    def test_abrupt_client_exit_runtime_and_cgroup_drain(self):
        # Unique unit and fixed bounded synthetic sleep; no caller input.
        run_id=uuid.uuid4().hex
        unit="ucli-sandbox-"+run_id+".service"
        env=sandbox._manager_env()
        def show():
            r=subprocess.run([sandbox.SYSTEMCTL,"--user","show",
                "--property=ControlGroup","--property=ActiveState","--property=LoadState",unit],
                env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                timeout=2,text=True)
            self.assertEqual(r.returncode,0)
            fields=dict(line.split("=",1) for line in r.stdout.splitlines() if "=" in line)
            return fields
        # Kill only the owned Python caller after proving its transient service
        # is running. Independent RuntimeMaxSec must drain the service.
        code=("from unittest.mock import patch; from ucli import sandbox; "
              "from types import SimpleNamespace; "
              "p=patch.object(sandbox.uuid,'uuid4',return_value=SimpleNamespace(hex="+repr(run_id)+")); "
              "p.start(); sandbox._execute(['sleep','30'])")
        with tempfile.TemporaryFile(dir="/tmp") as output:
            proc=subprocess.Popen([sys.executable,"-B","-c",code],cwd=str(Path(__file__).resolve().parents[1]),
                stdin=subprocess.DEVNULL,stdout=output,stderr=output)
            try:
                deadline=time.monotonic()+5
                while time.monotonic()<deadline and proc.poll() is None:
                    fields=show()
                    if fields.get("ActiveState")=="active" and fields.get("ControlGroup"):
                        break
                    time.sleep(.1)
                else:self.fail("synthetic transient service did not become active")
                cg=fields["ControlGroup"]
                self.assertTrue(cg.startswith("/") and cg.endswith("/"+unit))
                self.assertNotIn("..",Path(cg).parts)
                events=Path("/sys/fs/cgroup")/cg.lstrip("/")/"cgroup.events"
                self.assertIn("populated 1",events.read_text().splitlines())
                proc.kill()
                proc.wait(timeout=2)
                deadline=time.monotonic()+16
                while time.monotonic()<deadline:
                    fields=show()
                    drained=not events.exists() or "populated 0" in events.read_text().splitlines()
                    if drained and (fields.get("LoadState")=="not-found" or fields.get("ActiveState") in ("inactive","failed")):
                        break
                    time.sleep(.2)
                else:self.fail("independent runtime cleanup not confirmed")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
                # Scoped test teardown only, after checking independent recovery.
                self.assertTrue(sandbox._stop(unit))
