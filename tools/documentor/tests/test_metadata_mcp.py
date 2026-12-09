import json
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor.cli import dispatch, tools
from documentor.formats import DocumentError
from documentor.http_preview import server
from documentor.workspace import Workspace, digest
from test_v06 import request, HTTP as HTTPFixture

def doc(rev, stamp, body):
    return (f"# Example\n\n| Document control | Value |\n| --- | --- |\n"
            f"| Internal document revision | rev.{rev} |\n"
            f"| External document version | 1.0.0 |\n"
            f"| Last edited | {stamp} |\n\n## Body\n{body}\n").encode()

OLD = doc(1, "2020-01-01T00:00:00Z", "Private synthetic previous")
CURRENT = doc(2, "2021-01-01T00:00:00Z", "Private synthetic current")
ARGS = {"path":"a.md","expected":digest(CURRENT),"previous":"b.md","previous_expected":digest(OLD)}
NAME = "document_check_metadata"

class MetadataMCP(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/"a.md").write_bytes(CURRENT)
        (self.root/"b.md").write_bytes(OLD)
        self.ws = Workspace(self.tmp.name)
        self.addCleanup(self.ws.close)

    def test_opt_in_and_scope_before_io(self):
        self.assertNotIn(NAME,{t["name"] for t in tools(False)})
        tool = next(t for t in tools(False,metadata_tools=True) if t["name"]==NAME)
        self.assertTrue(tool["annotations"]["readOnlyHint"])
        self.assertFalse(tool["annotations"]["destructiveHint"])
        with patch.object(self.ws,"raw",side_effect=AssertionError("unexpected read")):
            for allowed,enabled in ((None,True),({"a.md"},True),({"b.md"},True),({"a.md","b.md"},False)):
                with self.assertRaises(DocumentError):
                    dispatch(self.ws,NAME,ARGS,False,allowed,metadata_tools=enabled)

    def test_structural_result_and_invalid_arguments(self):
        result=dispatch(self.ws,NAME,ARGS,False,{"a.md","b.md"},metadata_tools=True)
        self.assertTrue(result["ok"])
        self.assertEqual(result["transition"],"advanced")
        self.assertNotIn("Private synthetic",str(result))
        self.assertNotIn("2020-01-01",str(result))
        self.assertNotIn("rev.2",str(result))
        for args in ({**ARGS,"previous_expected":"0"*64}, {**ARGS,"expected":"0"*64},
                     {**ARGS,"extra":True}, {**ARGS,"previous_expected":1},
                     {k:v for k,v in ARGS.items() if k!="previous_expected"}):
            with self.assertRaises(DocumentError):
                dispatch(self.ws,NAME,args,False,{"a.md","b.md"},metadata_tools=True)
        self.assertEqual((self.root/"a.md").read_bytes(),CURRENT)
        self.assertEqual((self.root/"b.md").read_bytes(),OLD)

    def test_stdio_wire(self):
        msgs=[request("tools/list",rid=1),request("tools/call",{"name":NAME,"arguments":ARGS},rid=2)]
        command=[sys.executable,"-B","-m","documentor","--root",self.tmp.name,"mcp",
                 "--metadata-tools","--allow-path","a.md","--allow-path","b.md"]
        p=subprocess.run(command,input="\n".join(map(json.dumps,msgs))+"\n",text=True,capture_output=True,check=True)
        rows=list(map(json.loads,p.stdout.splitlines()))
        self.assertIn(NAME,{t["name"] for t in rows[0]["result"]["tools"]})
        self.assertEqual(rows[1]["result"]["structuredContent"]["transition"],"advanced")
        self.assertNotIn("Private synthetic",p.stdout)

class MetadataHTTP(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        (self.root/"a.md").write_bytes(CURRENT)
        (self.root/"b.md").write_bytes(OLD)
        self.ws=Workspace(self.tmp.name)
        self.token=secrets.token_urlsafe(32)
        self.http=server(self.ws,{"a.md"},self.token,metadata_tools=True)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True)
        self.thread.start()

    send=HTTPFixture.send

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=2)
        self.ws.close()
        self.tmp.cleanup()

    def test_loopback_read_only_and_nested_denial(self):
        single={k:ARGS[k] for k in ("path","expected")}
        req=request("tools/call",{"name":NAME,"arguments":single})
        self.assertEqual(self.send(req,{"Authorization":None})[0],401)
        status,reply,_=self.send(req)
        self.assertEqual(status,200)
        self.assertTrue(reply["result"]["structuredContent"]["ok"])
        denied=request("tools/call",{"name":NAME,"arguments":ARGS})
        self.assertTrue(self.send(denied)[1]["result"]["isError"])
        write=request("tools/call",{"name":"document_create","arguments":{"path":"a.md","text":"bad"}})
        self.assertTrue(self.send(write)[1]["result"]["isError"])
        self.assertEqual(self.http.server_address[0],"127.0.0.1")
        self.assertEqual((self.root/"a.md").read_bytes(),CURRENT)
