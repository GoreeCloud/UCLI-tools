import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import sandbox_workspace as ws, registry, resource_guard, sandbox_lab


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RegistryTests(unittest.TestCase):
    def test_no_remote_grant(self):
        for name in ("workspace-plan","workspace-run","workspace-export"):
            entry=registry.describe("ucli.sandbox."+name)["capabilities"][0]
            self.assertFalse(entry["remote_execution_allowed"])
            self.assertEqual(entry["mesh"]["state"],"required-unqualified")


@unittest.skipUnless(sys.platform=="linux" and hasattr(os,"getuid") and os.getuid()!=0,"owner-local Linux")
class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.root=self.base/"input"
        self.root.mkdir(mode=0o700)
        self.out=self.base/"output"
        self.out.mkdir(mode=0o700)
        self.plan=self.base/"plan.json"
        self.files=[{"name":name,"sha256":self.write(self.root/name,data)}
                    for name,data in (("a.txt",b"b\na\n"),("b.txt",b"a\nc\n"))]
        self.steps=[{"operation":"concat","inputs":["a.txt","b.txt"],"output":"joined.txt"},
                    {"operation":"sort-lines","inputs":["joined.txt"],"output":"sorted.txt"},
                    {"operation":"unique-lines","inputs":["sorted.txt"],"output":"result.txt"}]
        self.model={"schema_version":1,"files":self.files,"steps":self.steps,"result":"result.txt"}
        self.pin=self.write_plan(self.model)

    def write(self,path,data):
        path.write_bytes(data)
        path.chmod(0o600)
        return sha(data)

    def write_plan(self,model):
        return self.write(self.plan,json.dumps(model).encode())

    def args(self,pin=None):
        return str(self.root),str(self.plan),self.pin if pin is None else pin

    def test_preview_never_executes(self):
        with patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            result=ws.preview(*self.args())
        self.assertTrue(result["ok"],result)
        self.assertFalse(result["executed"])
        self.assertEqual(result["input_count"],2)
        self.assertEqual(result["input_bytes"],8)
        self.assertEqual(result["step_count"],3)
        self.assertFalse(result["host_workspace_mounted"])

    def test_bad_plan_refuses_before_execution(self):
        invalid=[dict(self.model,result="a.txt"),
                 dict(self.model,schema_version=True),
                 dict(self.model,files=[{"name":"../a.txt","sha256":"a"*64}]),
                 dict(self.model,files=self.files+self.files),
                 dict(self.model,steps=[{"operation":"shell","inputs":["a.txt"],"output":"result.txt"}]),
                 dict(self.model,steps=[{"operation":"concat","inputs":["future.txt"],"output":"result.txt"}]),
                 dict(self.model,steps=[{"operation":"concat","inputs":["a.txt"],"output":"a.txt"}]),
                 dict(self.model,steps=[{"operation":"concat","inputs":["a.txt","a.txt"],"output":"result.txt"}])]
        with patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            for model in invalid:
                self.assertFalse(ws.run(*self.args(self.write_plan(model)))["ok"])
            self.write_plan(self.model)
            self.assertFalse(ws.run(*self.args("0"*64))["ok"])
            raw=b'{"schema_version":1,"schema_version":1}'
            self.assertFalse(ws.run(*self.args(self.write(self.plan,raw)))["ok"])

    def test_input_mutation_and_permissions(self):
        with patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            self.write(self.root/"a.txt",b"changed")
            self.assertFalse(ws.run(*self.args())["ok"])
            self.write(self.root/"a.txt",b"b\na\n")
            (self.root/"a.txt").chmod(0o644)
            self.assertFalse(ws.run(*self.args())["ok"])

    def test_input_symlink_and_hardlink(self):
        with patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            path=self.root/"a.txt"
            target=self.base/"original.txt"
            path.rename(target)
            path.symlink_to(target)
            self.assertFalse(ws.run(*self.args())["ok"])
            path.unlink()
            os.link(target,path)
            self.assertFalse(ws.run(*self.args())["ok"])

    def test_aggregate_limit(self):
        with patch.object(ws,"MAX_TOTAL",7),patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(ws.run(*self.args())["ok"])

    def test_digest_only_result(self):
        raw=b"a\nb\nc\n"
        with patch.object(ws,"_execute",return_value=("complete",raw)):
            result=ws.run(*self.args())
        self.assertEqual(result["result_sha256"],sha(raw))
        self.assertEqual(result["result_bytes"],len(raw))
        self.assertNotIn("stdout",result)
        self.assertNotIn("result",result)

    def test_export_requires_matching_digest_and_no_overwrite(self):
        dest=self.out/"result.txt"
        raw=b"a\nb\nc\n"
        with patch.object(ws,"_execute",return_value=("complete",raw)):
            self.assertEqual(ws.export(*self.args(),"0"*64,str(dest))["status"],"result-mismatch")
            self.assertFalse(dest.exists())
            result=ws.export(*self.args(),sha(raw),str(dest))
            self.assertTrue(result["ok"],result)
        self.assertEqual(dest.read_bytes(),raw)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode),0o600)
        self.assertEqual(dest.stat().st_nlink,1)
        with patch.object(ws,"_execute",side_effect=AssertionError("must not execute")):
            self.assertFalse(ws.export(*self.args(),sha(raw),str(dest))["ok"])
            self.assertFalse(ws.export(*self.args(),sha(raw),str(self.root/"new.txt"))["ok"])
        self.assertEqual(dest.read_bytes(),raw)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),["result.txt"])

    def test_cleanup_failure_no_publication(self):
        dest=self.out/"result.txt"
        with patch.object(ws,"_execute",return_value=("cleanup-unconfirmed",b"secret")):
            self.assertEqual(ws.export(*self.args(),sha(b"secret"),str(dest))["status"],"cleanup-unconfirmed")
        self.assertFalse(dest.exists())

    def test_worker_has_no_host_mount(self):
        job,_=ws._load(*self.args())
        with patch.object(sandbox_lab,"_base",return_value=["bwrap"]),patch.object(resource_guard,"_run_isolated",return_value=("complete",b"x")) as run:
            self.assertEqual(ws._execute(job),("complete",b"x"))
        args,data=run.call_args.args
        self.assertEqual(args,["bwrap","--remount-ro","/","--","/usr/bin/python3","-I","-B","-S","-c",ws.WORKER])
        self.assertNotIn(str(self.root).encode(),data)
        self.assertEqual(run.call_args.kwargs,{"timeout":30})

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS")=="1","opt-in transient resource guard")
    def test_actual_workspace_and_export(self):
        raw=b"a\nb\nc\n"
        observed=ws.run(*self.args())
        self.assertTrue(observed["ok"],observed)
        self.assertEqual(observed["result_sha256"],sha(raw))
        dest=self.out/"result.txt"
        result=ws.export(*self.args(),sha(raw),str(dest))
        self.assertTrue(result["ok"],result)
        self.assertEqual(dest.read_bytes(),raw)
        self.assertEqual((self.root/"a.txt").read_bytes(),b"b\na\n")
        self.assertEqual((self.root/"b.txt").read_bytes(),b"a\nc\n")
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),["a.txt","b.txt"])
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),["result.txt"])


if __name__=="__main__":
    unittest.main()
