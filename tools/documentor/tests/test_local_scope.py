import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

class LocalScopeTests(unittest.TestCase):
    def test_reject_implicit_and_invalid_grants(self):
        with tempfile.TemporaryDirectory() as root:
            base=[sys.executable,"-m","documentor","--root",root,"mcp"]
            for flags in ([],["--allow-write"],["--allow-path","a.md","--allow-write"],["--allow-path","a.md","--allow-write-path","a.md"],["--allow-path","a.md","--allow-path","a.md"],["--allow-path","a.md","--allow-write","--allow-write-path","b.md"],["--allow-path","../outside.md"],sum((["--allow-path",f"f{i}.md"] for i in range(33)),[])):
                with self.subTest(flags=flags):
                    result=subprocess.run(base+flags,input="",capture_output=True,text=True,timeout=10)
                    self.assertNotEqual(result.returncode,0)
                    self.assertEqual(result.stdout,"")
                    self.assertFalse(list(Path(root).iterdir()))
    def test_granted_write_subset(self):
        with tempfile.TemporaryDirectory() as root:
            flags=[sys.executable,"-m","documentor","--root",root,"mcp","--allow-path","a.md","--allow-path","b.md","--allow-write","--allow-write-path","a.md"]
            requests=[{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}},{"jsonrpc":"2.0","method":"notifications/initialized"}]
            for i,path in enumerate(("a.md","b.md","private.md"),2):
                requests.append({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"document_create","arguments":{"path":path,"text":"Synthetic"}}})
            result=subprocess.run(flags,input="\n".join(map(json.dumps,requests))+"\n",capture_output=True,text=True,check=True,timeout=10)
            rows={r["id"]:r["result"] for r in map(json.loads,result.stdout.splitlines())}
            self.assertFalse(rows[2].get("isError",False))
            self.assertTrue(rows[3]["isError"])
            self.assertTrue(rows[4]["isError"])
            self.assertEqual([p.name for p in Path(root).iterdir()],["a.md"])

if __name__=="__main__": unittest.main()
