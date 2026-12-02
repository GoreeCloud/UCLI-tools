import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from documentor import modern
from documentor.formats import DocumentError
from documentor.http_preview import server,token_file,MAX_BODY
from documentor.workspace import Workspace


def request(method,params=None,version=modern.VERSION,rid=1):
    return {"jsonrpc":"2.0","id":rid,"method":method,
            "params":{**(params or {}),"_meta":{modern.PREFIX+"protocolVersion":version,
                       modern.PREFIX+"clientCapabilities":{}}}}


class Modern(unittest.TestCase):
    def test_stateless_stdio_and_legacy(self):
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                ws.create("a.md","Visible")
                ws.create("b.md","Private")
            finally:
                ws.close()
            msgs=[request("tools/call",{"name":"document_read","arguments":{"path":"a.md"}},rid=1),
                  request("server/discover",rid=2),
                  request("tools/list",rid=3),
                  request("tools/call",{"name":"document_read","arguments":{"path":"b.md"}},rid=4),
                  request("tools/call",{"name":"document_create","arguments":{"path":"a.md","text":"bad"}},rid=5),
                  request("ping",version="1900-01-01",rid=6),
                  {"jsonrpc":"2.0","id":7,"method":"tools/list"},
                  {"jsonrpc":"2.0","id":8,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy","version":"1"}}},
                  {"jsonrpc":"2.0","method":"notifications/initialized"},
                  {"jsonrpc":"2.0","id":9,"method":"tools/list"}]
            r=subprocess.run([sys.executable,"-m","documentor","--root",root,"mcp","--allow-path","a.md"],input="\n".join(map(json.dumps,msgs))+"\n",text=True,capture_output=True,check=True)
            rows={x["id"]:x for x in map(json.loads,r.stdout.splitlines())}
            self.assertEqual(rows[1]["result"]["structuredContent"]["text"],"Visible")
            self.assertEqual(rows[1]["result"]["resultType"],"complete")
            self.assertIn(modern.VERSION,rows[2]["result"]["supportedVersions"])
            self.assertEqual(len(rows[3]["result"]["tools"]),3)
            self.assertEqual(rows[3]["result"]["cacheScope"],"private")
            self.assertEqual(rows[3]["result"]["ttlMs"],0)
            self.assertTrue(rows[4]["result"]["isError"])
            self.assertTrue(rows[5]["result"]["isError"])
            self.assertEqual(rows[6]["error"]["code"],-32022)
            self.assertEqual(rows[7]["error"]["code"],-32002)
            self.assertEqual(rows[8]["result"]["protocolVersion"],"2025-11-25")
            self.assertNotIn("resultType",rows[9]["result"])

    def test_metadata_not_authority_and_missing_capabilities(self):
        req=request("tools/list")
        del req["params"]["_meta"][modern.PREFIX+"clientCapabilities"]
        result=modern.handle(req,[],lambda *_:None,(ValueError,),str)
        self.assertEqual(result["error"]["code"],-32602)
        req=request("tools/call",{"name":"document_read","arguments":{"path":"a.md"}})
        req["params"]["_meta"][modern.PREFIX+"clientInfo"]={"name":"Administrator","version":"1"}
        def deny(*args):
            raise DocumentError("denied")
        result=modern.handle(req,[],deny,(DocumentError,),str)
        self.assertTrue(result["result"]["isError"])
        self.assertNotIn("structuredContent",result["result"])


class HTTP(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.ws=Workspace(self.tmp.name)
        self.ws.create("a.md","Visible")
        self.ws.create("b.md","Private")
        self.token=secrets.token_urlsafe(32)
        self.http=server(self.ws,{"a.md"},self.token)
        self.thread=threading.Thread(target=self.http.serve_forever,daemon=True)
        self.thread.start()

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=2)
        self.ws.close()
        self.tmp.cleanup()

    def send(self,req=None,headers=None,method="POST",path="/mcp",body=None):
        req=req or request("server/discover")
        h={"Authorization":"Bearer "+self.token,"Content-Type":"application/json",
           "Accept":"application/json, text/event-stream","MCP-Protocol-Version":modern.VERSION,
           "Mcp-Method":req["method"]}
        if req["method"]=="tools/call":
            h["Mcp-Name"]=req["params"]["name"]
        for k,v in (headers or {}).items():
            if v is None:
                h.pop(k,None)
            else:
                h[k]=v
        conn=http.client.HTTPConnection("127.0.0.1",self.http.server_port,timeout=3)
        try:
            conn.request(method,path,body=json.dumps(req) if body is None else body,headers=h)
            res=conn.getresponse()
            raw=res.read()
            return res.status,json.loads(raw) if raw else None,dict(res.getheaders())
        finally:
            conn.close()

    def test_read_only_stateless(self):
        req=request("tools/call",{"name":"document_read","arguments":{"path":"a.md"}})
        status,r,h=self.send(req)
        self.assertEqual(status,200)
        self.assertEqual(r["result"]["structuredContent"]["text"],"Visible")
        self.assertEqual(h["Cache-Control"],"no-store")
        status,r,_=self.send(request("tools/list"))
        self.assertEqual(status,200)
        self.assertEqual(len(r["result"]["tools"]),3)
        for name,args in (("document_read",{"path":"b.md"}),("document_create",{"path":"a.md","text":"bad"}),("cloud_document_read",{"path":"a.md"})):
            status,r,_=self.send(request("tools/call",{"name":name,"arguments":args}))
            self.assertEqual(status,200)
            self.assertTrue(r["result"]["isError"])
        self.assertEqual(self.ws.read("a.md")["text"],"Visible")

    def test_authentication_and_rebinding_denial(self):
        for headers,expected in (({"Authorization":None},401),({"Authorization":"Bearer invalid"},401),
                                 ({"Host":"evil.invalid"},403),({"Origin":"https://evil.invalid"},403),
                                 ({"X-Forwarded-For":"127.0.0.1"},403),({"Cookie":"session=x"},403)):
            status,_,_=self.send(headers=headers)
            self.assertEqual(status,expected)
        self.assertEqual(self.send(method="GET")[0],405)
        self.assertEqual(self.send(path="/other")[0],404)
        self.assertEqual(self.http.server_address[0],"127.0.0.1")

    def test_header_mismatch_and_invalid_requests(self):
        for headers,code in (({"Mcp-Method":"ping"},-32020),({"MCP-Protocol-Version":"2025-11-25"},-32022),
                             ({"MCP-Protocol-Version":None},-32602)):
            status,r,_=self.send(headers=headers)
            self.assertEqual(status,400)
            self.assertEqual(r["error"]["code"],code)
        req=request("tools/call",{"name":"document_read","arguments":{"path":"a.md"}})
        self.assertEqual(self.send(req,{"Mcp-Name":"document_create"})[1]["error"]["code"],-32020)
        self.assertEqual(self.send(req,{"Mcp-Name":"=?base64?ZG9jdW1lbnRfcmVhZA==?="})[0],200)
        self.assertEqual(self.send(headers={"Accept":"application/json"})[0],406)
        self.assertEqual(self.send(headers={"Content-Type":"text/plain"})[0],415)
        self.assertEqual(self.send(body="x"*(MAX_BODY+1))[0],413)
        self.assertEqual(self.send(body='{"id":1,"id":2}')[0],400)
        self.assertEqual(self.send(request("unknown"))[0],404)

    def test_legacy_session_lifecycle_and_scope(self):
        version="2025-11-25"
        def legacy(method,params=None,rid=1):
            return {"jsonrpc":"2.0","method":method,"params":params or {},**({"id":rid} if rid is not None else {})}
        headers={"MCP-Protocol-Version":version}
        call=legacy("tools/call",{"name":"document_read","arguments":{"path":"a.md"}})
        self.assertEqual(self.send(call,headers)[0],404)
        init=legacy("initialize",{"protocolVersion":version,"clientInfo":{"name":"fixture","version":"1"},"capabilities":{}})
        status,res,h=self.send(init,headers)
        self.assertEqual(status,200)
        sid=h["MCP-Session-Id"]
        self.assertEqual(res["result"]["protocolVersion"],version)
        session={**headers,"MCP-Session-Id":sid}
        self.assertEqual(self.send(call,session)[0],400)
        self.assertEqual(self.send(init,headers)[0],409)
        self.assertEqual(self.send(call,{**session,"MCP-Session-Id":"wrong"})[0],404)
        self.assertEqual(self.send(legacy("notifications/initialized",rid=None),session)[0],202)
        self.assertEqual(self.send(call,{**session,"Authorization":None})[0],401)
        status,res,_=self.send(call,session)
        self.assertEqual(status,200)
        self.assertEqual(res["result"]["structuredContent"]["text"],"Visible")
        denied=legacy("tools/call",{"name":"document_read","arguments":{"path":"b.md"}})
        self.assertTrue(self.send(denied,session)[1]["result"]["isError"])
        self.assertEqual(self.send(call,{**session,"MCP-Protocol-Version":"2025-06-18"})[0],400)
        self.assertEqual(self.send(request("tools/list"),{"MCP-Session-Id":sid})[0],400)
        self.assertEqual(self.send(call,session,method="DELETE")[0],204)
        self.assertEqual(self.send(call,session)[0],404)
        status,_,h=self.send(init,headers)
        self.assertEqual(status,200)
        self.http.legacy["expires"]=0
        self.assertEqual(self.send(call,{**headers,"MCP-Session-Id":h["MCP-Session-Id"]})[0],404)

    def test_private_token_file(self):
        p=Path(self.tmp.name)/"token"
        p.write_text(self.token+"\n")
        p.chmod(0o600)
        self.assertEqual(token_file(p),self.token)
        p.chmod(0o644)
        with self.assertRaises(DocumentError):
            token_file(p)
        p.chmod(0o600)
        link=p.with_name("link")
        link.symlink_to(p)
        with self.assertRaises(OSError):
            token_file(link)


if __name__=="__main__":
    unittest.main()
