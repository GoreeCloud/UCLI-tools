import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import formats, history
from documentor.cli import dispatch, tools
from documentor.formats import DocumentError
from documentor.workspace import Workspace

class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = Workspace(self.root, history_enabled=True)

    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def create(self, path="a.md", text="First\nSecond\n"):
        return self.ws.create(path, text)["revision"]

    def test_snapshot_restore_exact_bytes_all_formats(self):
        for ext in formats.EDITABLE:
            name = "a"+ext
            initial = self.create(name)
            original = (self.root/name).read_bytes()
            modified = self.ws.replace(name,initial,"First","Changed")
            self.assertEqual(modified["snapshot_revision"],initial)
            rev = modified["revision"]
            snapshots = self.ws.revisions(name)
            self.assertEqual(snapshots["snapshots"],[{"revision":initial,"bytes":len(original)}])
            preview = self.ws.restore(name,rev,initial,True)
            self.assertEqual(preview["revision"],initial)
            self.assertEqual(self.ws.read(name)["revision"],rev)
            self.ws.restore(name,rev,initial)
            self.assertEqual((self.root/name).read_bytes(),original)
            self.assertEqual({x["revision"] for x in self.ws.revisions(name)["snapshots"]},{initial,rev})

    def test_snapshot_opt_in_no_dry_run_side_effect(self):
        rev = self.create()
        self.ws.append("a.md",rev,"preview",True)
        self.assertFalse((self.root/history.DIRECTORY).exists())
        disabled = Workspace(self.root)
        try:
            disabled.append("a.md",rev,"real")
            self.assertFalse((self.root/history.DIRECTORY).exists())
            with self.assertRaises(DocumentError):
                disabled.revisions("a.md")
        finally:
            disabled.close()

    def test_snapshot_directory_and_file_modes(self):
        rev = self.create()
        self.ws.append("a.md",rev,"edit")
        d = self.root/history.DIRECTORY
        self.assertEqual(d.stat().st_mode & 0o777,0o700)
        self.assertEqual(next(d.iterdir()).stat().st_mode & 0o777,0o600)
        with self.assertRaises(DocumentError):
            self.ws.read(history.DIRECTORY+"/private.md")

    def test_snapshot_integrity_fail_closed(self):
        rev = self.create()
        current = self.ws.append("a.md",rev,"edit")["revision"]
        f = self.root/history.DIRECTORY/history.filename("a.md",rev)
        f.write_bytes(b"tampered")
        with self.assertRaises(DocumentError):
            self.ws.restore("a.md",current,rev)
        self.assertEqual(self.ws.read("a.md")["revision"],current)

    def test_snapshot_path_isolation_and_stale_restore(self):
        rev = self.create()
        current = self.ws.append("a.md",rev,"edit")["revision"]
        other = self.create("b.md","other")
        with self.assertRaises(DocumentError):
            self.ws.restore("b.md",other,rev)
        with self.assertRaises(DocumentError):
            self.ws.restore("a.md",rev,rev)
        self.assertEqual(self.ws.read("a.md")["revision"],current)

    def test_snapshot_quota_does_not_change_document(self):
        rev = self.create()
        with patch.object(history,"MAX_BYTES",1):
            with self.assertRaises(DocumentError):
                self.ws.append("a.md",rev,"edit")
        self.assertEqual(self.ws.read("a.md")["revision"],rev)

    def test_snapshot_symlink_rejected(self):
        rev = self.create()
        with tempfile.TemporaryDirectory() as elsewhere:
            (self.root/history.DIRECTORY).symlink_to(elsewhere,target_is_directory=True)
            with self.assertRaises(OSError):
                self.ws.append("a.md",rev,"edit")
            self.assertEqual(self.ws.read("a.md")["revision"],rev)
            self.assertEqual(list(Path(elsewhere).iterdir()),[])

    def test_patch_atomic_and_dry_run(self):
        rev = self.create()
        edits = [{"old":"First","new":"One"},{"old":"Second","new":"Two"}]
        preview = self.ws.patch("a.md",rev,edits,True)
        self.assertTrue(preview["changed"])
        self.assertEqual(self.ws.read("a.md")["revision"],rev)
        result = self.ws.patch("a.md",rev,edits)
        self.assertEqual(result["revision"],preview["revision"])
        self.assertEqual(self.ws.read("a.md")["text"],"One\nTwo\n")
        self.assertEqual(result["snapshot_revision"],rev)

    def test_patch_late_failure_no_change_or_snapshot(self):
        rev = self.create()
        with self.assertRaises(DocumentError):
            self.ws.patch("a.md",rev,[{"old":"First","new":"Changed"},{"old":"missing","new":"x"}])
        self.assertEqual(self.ws.read("a.md")["revision"],rev)
        self.assertFalse((self.root/history.DIRECTORY).exists())

    def test_patch_bounds(self):
        rev = self.create()
        for edits in ([],[{"old":"a","new":"b"}]*33,[{"old":"","new":"x"}],[{"old":"First","new":2}],[{"old":"First","new":"a","extra":1}]):
            with self.assertRaises(DocumentError):
                self.ws.patch("a.md",rev,edits)
        self.assertEqual(self.ws.read("a.md")["revision"],rev)

    def test_mcp_exact_scope_and_write_subset(self):
        rev = self.create()
        self.create("secret.md","private")
        allow = {"a.md","a.html","b.md"}
        writes = {"b.md","a.html"}
        self.assertEqual(dispatch(self.ws,"document_read",{"path":"a.md"},True,allow,writes)["revision"],rev)
        for name,args in [
            ("document_read",{"path":"secret.md"}),
            ("document_append",{"path":"a.md","expected":rev,"text":"bad"}),
            ("document_export",{"source":"secret.md","target":"a.html","expected":rev}),
            ("document_export",{"source":"a.md","target":"secret.html","expected":rev}),
            ("document_restore",{"path":"a.md","expected":rev,"revision":rev}),
            ("document_revisions",{"path":"secret.md"}),
        ]:
            with self.assertRaises(DocumentError):
                dispatch(self.ws,name,args,True,allow,writes)
        dispatch(self.ws,"document_export",{"source":"a.md","target":"a.html","expected":rev},True,allow,writes)
        dispatch(self.ws,"document_create",{"path":"b.md","text":"new"},True,allow,writes)
        self.assertEqual(self.ws.read("b.md")["text"],"new")

    def test_mcp_tool_discovery_history_gate(self):
        self.assertEqual({x["name"] for x in tools(False)},{"document_formats","document_read","document_templates"})
        self.assertEqual(len(tools(True)),9)
        self.assertEqual(len(tools(False,True)),4)
        self.assertEqual(len(tools(True,True)),11)
        schema = next(x["inputSchema"] for x in tools(True) if x["name"]=="document_patch")
        self.assertEqual(schema["properties"]["edits"]["maxItems"],32)
        self.assertFalse(schema["properties"]["edits"]["items"]["additionalProperties"])

    def test_mcp_scoped_stdio_and_history(self):
        rev = self.create()
        self.create("secret.md","hidden")
        args = [sys.executable,"-m","documentor","--root",str(self.root),"--history","mcp","--allow-write","--allow-path","a.md","--allow-write-path","a.md"]
        def request(i,method,params):
            return {"jsonrpc":"2.0","id":i,"method":method,"params":params}
        def call(i,name,arguments):
            return request(i,"tools/call",{"name":name,"arguments":arguments})
        messages = [
            request(1,"initialize",{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}),
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            request(2,"tools/list",{}),
            call(3,"document_read",{"path":"secret.md"}),
            call(4,"document_patch",{"path":"a.md","expected":rev,"edits":[{"old":"First","new":"Changed"}]}),
            call(5,"document_revisions",{"path":"a.md"}),
        ]
        r = subprocess.run(args,input="\n".join(map(json.dumps,messages))+"\n",text=True,capture_output=True,check=True)
        self.assertEqual(r.stderr,"")
        rows = list(map(json.loads,r.stdout.splitlines()))
        self.assertEqual(len(rows[1]["result"]["tools"]),11)
        self.assertTrue(rows[2]["result"]["isError"])
        self.assertFalse(rows[3]["result"].get("isError",False))
        snapshots = json.loads(rows[4]["result"]["content"][0]["text"])["snapshots"]
        self.assertEqual(snapshots[0]["revision"],rev)

    def test_invalid_scope_launch(self):
        r = subprocess.run([sys.executable,"-m","documentor","--root",str(self.root),"mcp","--allow-write","--allow-path","a.md","--allow-write-path","b.md"],input="",text=True,capture_output=True)
        self.assertEqual(r.returncode,1)
        self.assertIn("matching --allow-path",r.stderr)

    def test_rich_html(self):
        text = "# Heading\n\n**Bold** and *italic* and `<tag>`\n- First\n- Second\n3. Third\n4. Fourth\n\n| Key | Value |\n| --- | --- |\n| A | B |\n\n> Quote\n\n```python\n<script>\n```\n"
        html = formats.render(".html",text).decode()
        for fragment in ("<h1>Heading</h1>","<strong>Bold</strong>","<em>italic</em>","<code>&lt;tag&gt;</code>","<ul><li>First</li><li>Second</li></ul>",'<ol start="3"><li>Third</li><li>Fourth</li></ol>','<th scope="col">Key</th>',"<td>A</td>","<blockquote><p>Quote</p></blockquote>","<pre><code>&lt;script&gt;</code></pre>","Content-Security-Policy"):
            self.assertIn(fragment,html)
        self.assertNotIn("<script>",html)

    def test_html_no_active_content_and_literal_unclosed_fence(self):
        raw = "![x](https://example.invalid/pixel)\n[link](javascript:alert(1))\n<img src=x onerror=alert(1)>\n```\n<script>"
        html = formats.render(".html",raw).decode()
        self.assertNotIn("<img",html)
        self.assertNotIn("<a ",html)
        self.assertNotIn("<script>",html)
        self.assertIn("```\n&lt;script&gt;",html)

    def test_cli_patch_history_restore_roundtrip(self):
        args = [sys.executable,"-m","documentor","--root",str(self.root),"--history"]
        rev = self.create()
        r = subprocess.run(args+["patch","a.md","--expected",rev],input='[{"old":"First","new":"Updated"}]',text=True,capture_output=True,check=True)
        current = json.loads(r.stdout)["revision"]
        r = subprocess.run(args+["revisions","a.md"],text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(r.stdout)["snapshots"][0]["revision"],rev)
        r = subprocess.run(args+["restore","a.md","--expected",current,"--revision",rev],text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(r.stdout)["revision"],rev)
        self.assertEqual(self.ws.read("a.md")["revision"],rev)

    def test_duplicate_json_key_is_rejected(self):
        rev = self.create()
        args = [sys.executable,"-m","documentor","--root",str(self.root)]
        r = subprocess.run(args+["replace","a.md","--expected",rev],input='{"old":"First","old":"Second","new":"Updated"}',text=True,capture_output=True)
        self.assertEqual(r.returncode,1)
        self.assertEqual(self.ws.read("a.md")["revision"],rev)
        r = subprocess.run(args+["mcp","--allow-path","a.md"],input='{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n',text=True,capture_output=True,check=True)
        self.assertEqual(json.loads(r.stdout)["error"]["code"],-32700)

    def test_legacy_office_package_still_editable(self):
        # The existing package rendering was intentionally preserved.
        for ext in (".docx",".odt"):
            text="# Heading\n**literal**\n"
            raw = formats.render(ext,text)
            self.assertEqual(formats.read(ext,raw),(text,True))

if __name__ == "__main__":
    unittest.main()
