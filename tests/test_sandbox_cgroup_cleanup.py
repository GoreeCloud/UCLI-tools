"""Cleanup must combine the manager state with kernel cgroup evidence."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox

UNIT = "ucli-sandbox-" + "a"*32 + ".service"

class CgroupCleanupTests(unittest.TestCase):
    def test_scope_and_guard(self):
        argv = sandbox._service_argv(UNIT,sandbox._argv(["true"]))
        self.assertIn("--slice=app.slice",argv)
        self.assertEqual(argv[argv.index(sandbox._GUARD)+1],UNIT)
        self.assertIn("if line != expected:",sandbox._GUARD)

    def test_drain_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/UNIT
            with patch.object(sandbox,"_cgroup_path",return_value=path):
                self.assertTrue(sandbox._cgroup_drained(UNIT))
                path.mkdir()
                self.assertFalse(sandbox._cgroup_drained(UNIT))
                events=path/"cgroup.events"
                for raw,expected in (("populated 1\nfrozen 0\n",False),("populated 0\nfrozen 0\n",True),("",False),("populated 0\npopulated 1\n",False),("populated 2\n",False)):
                    events.write_text(raw)
                    self.assertEqual(sandbox._cgroup_drained(UNIT),expected)
            with patch.object(sandbox,"_cgroup_path",side_effect=PermissionError):
                self.assertFalse(sandbox._cgroup_drained(UNIT))

    def test_manager_and_kernel_both_required(self):
        with patch.object(sandbox,"_manager_env",return_value={}),patch.object(sandbox.subprocess,"run") as run,patch.object(sandbox,"_cgroup_drained") as drain:
            for manager,empty,expected in ((b"LoadState=loaded\nActiveState=inactive\n",True,True),(b"LoadState=not-found\nActiveState=inactive\n",True,True),(b"LoadState=loaded\nActiveState=inactive\n",False,False),(b"LoadState=loaded\nActiveState=active\n",True,False)):
                run.side_effect=[subprocess.CompletedProcess([],0),subprocess.CompletedProcess([],0,stdout=manager)]
                drain.return_value=empty
                self.assertEqual(sandbox._stop(UNIT),expected)
            run.reset_mock()
            self.assertFalse(sandbox._stop("unrelated.service"))
            run.assert_not_called()

    def test_live_drain_denial(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        with patch.object(sandbox,"_cgroup_drained",return_value=False):
            result=sandbox._execute(["true"])
            self.assertFalse(result["cleanup_confirmed"])
            self.assertFalse(result["ok"])
        self.assertTrue(sandbox.monitor()["idle"])
