import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor.cli import dispatch, tools
from documentor.formats import DocumentError
from documentor.workspace import Workspace, digest
from test_v06 import request

SOURCE = "# Example\n\n## Purpose\n\nSynthetic body.\n"
OLD = ("# Example\n\n| Document control | Value |\n| --- | --- |\n"
       "| Internal document revision | rev.1 |\n| External document version | 1.0.0 |\n"
       "| Last edited | 2020-01-01T00:00:00Z |\n\n## Purpose\n\nOld body.\n").encode()
CURRENT = OLD.replace(b"rev.1",b"rev.2").replace(b"2020-01-01",b"2021-01-01").replace(b"Old body.",b"Current body.")

class MetadataWrites(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)
        self.grants = {"new.md","legacy.md","current.md"}
        (self.root/"legacy.md").write_text(SOURCE)
        (self.root/"current.md").write_bytes(CURRENT)

    def invoke(self,name,args,allowed=None,writes=None):
        return dispatch(self.ws,name,args,True,self.grants if allowed is None else allowed,
                        self.grants if writes is None else writes,metadata_tools=True,metadata_writes=True)

    def apply(self,name,args):
        preview=self.invoke(name,args)
        self.assertFalse(preview["applied"])
        return self.invoke(name,{**args,"apply":True,"expected_plan":preview["plan_sha256"]})

    def test_controlled_only_inventory(self):
        listed=tools(True,True,metadata_tools=True,metadata_writes=True)
        names={t["name"] for t in listed}
        self.assertEqual({t["name"] for t in listed if not t["annotations"]["readOnlyHint"]},
                         {"document_metadata_create","document_metadata_init","document_metadata_patch","document_metadata_restore"})
        self.assertIn("document_check_metadata",names)
        self.assertNotIn("document_restore",names)
        self.assertNotIn("document_metadata_patch",{t["name"] for t in tools(True,True,metadata_tools=True)})
        for flags in ((False,True,False,True),(True,False,False,True),(True,True,True,True),(True,True,False,False)):
            with self.assertRaises(DocumentError):
                tools(*flags,metadata_writes=True)

    def test_grants_and_bypass_denied_before_io(self):
        args={"path":"current.md","expected":digest(CURRENT),"edits":[{"old":"Current","new":"Changed"}]}
        with patch.object(self.ws,"raw",side_effect=AssertionError("unexpected read")):
            for allowed,writes in ((set(),self.grants),(self.grants,set())):
                with self.assertRaises(DocumentError):
                    self.invoke("document_metadata_patch",args,allowed,writes)
            with self.assertRaises(DocumentError):
                self.invoke("document_replace",{"path":"current.md","expected":digest(CURRENT),"old":"Current","new":"bad"})
        self.assertEqual((self.root/"current.md").read_bytes(),CURRENT)

    def test_create_init_patch_restore(self):
        from documentor import history
        self.assertTrue(self.apply("document_metadata_create",{"path":"new.md","text":SOURCE,"edition":"1.0.0"})["readback_verified"])
        self.assertTrue(self.apply("document_metadata_init",{"path":"legacy.md","expected":digest(SOURCE.encode()),"edition":"1.0.0"})["readback_verified"])
        snapshot=history.save(self.ws,"current.md",OLD)
        args={"path":"current.md","expected":digest(CURRENT),"edits":[{"old":"Current body.","new":"Edited body."}]}
        before=self.invoke("document_metadata_patch",args)
        with self.assertRaises(DocumentError):
            self.invoke("document_metadata_patch",{**args,"apply":True,"expected_plan":"0"*64})
        self.assertEqual((self.root/"current.md").read_bytes(),CURRENT)
        # Restore first, avoiding a same-second subsequent save.
        restored=self.apply("document_metadata_restore",{"path":"current.md","expected":digest(CURRENT),"snapshot_revision":snapshot})
        self.assertEqual(restored["internal_revision"],"rev.3")
        self.assertIn(b"Old body.",(self.root/"current.md").read_bytes())
        # Separate fixture exercises successful patch.
        (self.root/"current.md").write_bytes(CURRENT)
        self.assertTrue(self.invoke("document_metadata_patch",{**args,"apply":True,"expected_plan":before["plan_sha256"]})["readback_verified"])

    def test_stdio_controlled_mode(self):
        args={"path":"new.md","text":SOURCE,"edition":"1.0.0"}
        command=[sys.executable,"-B","-m","documentor","--root",self.tmp.name,"--history","mcp",
                 "--metadata-tools","--metadata-writes","--allow-write","--allow-path","new.md","--allow-write-path","new.md"]
        messages=[request("tools/list",rid=1),request("tools/call",{"name":"document_metadata_create","arguments":args},rid=2)]
        p=subprocess.run(command,input="\n".join(map(json.dumps,messages))+"\n",text=True,capture_output=True,check=True)
        rows=list(map(json.loads,p.stdout.splitlines()))
        self.assertNotIn("document_create",{t["name"] for t in rows[0]["result"]["tools"]})
        plan=rows[1]["result"]["structuredContent"]["plan_sha256"]
        self.assertFalse((self.root/"new.md").exists())
        msg=request("tools/call",{"name":"document_metadata_create","arguments":{**args,"apply":True,"expected_plan":plan}})
        p=subprocess.run(command,input=json.dumps(msg)+"\n",text=True,capture_output=True,check=True)
        self.assertTrue(json.loads(p.stdout)["result"]["structuredContent"]["readback_verified"])
        p=subprocess.run([x for x in command if x!="--history"],input="",text=True,capture_output=True)
        self.assertNotEqual(p.returncode,0)
