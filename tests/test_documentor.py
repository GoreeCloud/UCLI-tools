import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from documentor import formats
from documentor.cli import dispatch
from documentor.workspace import Workspace
from documentor.formats import DocumentError

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = Workspace(self.root)
    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def test_editable_roundtrips(self):
        text = "# Title\nCafé & <special>\n  spaces\t中文\n\n"
        for ext in formats.EDITABLE:
            name = "test" + ext
            rev = self.ws.create(name, text)["revision"]
            item = self.ws.read(name)
            self.assertEqual(item["text"], text)
            self.assertTrue(item["editable"])
            self.assertEqual(item["revision"], rev)
            changed = self.ws.replace(name, rev, "Café", "Notes")
            self.assertEqual(self.ws.read(name)["text"], text.replace("Café", "Notes"))
            self.assertEqual(self.ws.read(name)["revision"], changed["revision"])

    def test_no_overwrite(self):
        self.ws.create("note.md","original")
        with self.assertRaises(FileExistsError):
            self.ws.create("note.md","other")
        self.assertEqual(self.ws.read("note.md")["text"],"original")

    def test_stale_revision(self):
        rev = self.ws.create("note.md","original")["revision"]
        self.ws.append("note.md",rev," update")
        with self.assertRaises(DocumentError):
            self.ws.append("note.md",rev," stale")
        self.assertEqual(self.ws.read("note.md")["text"], "original update")

    def test_dry_run_and_ambiguous_replace(self):
        rev = self.ws.create("note.md","a a b")["revision"]
        with self.assertRaises(DocumentError):
            self.ws.replace("note.md",rev,"a","c")
        preview = self.ws.replace("note.md",rev,"b","c",True)
        self.assertTrue(preview["dry_run"])
        self.assertEqual(self.ws.read("note.md")["revision"],rev)
        self.assertEqual(self.ws.replace("note.md",rev,"b","c")["revision"],preview["revision"])

    def test_export_escapes_html(self):
        rev = self.ws.create("note.md","# Heading\n<script>alert(1)</script>")["revision"]
        self.ws.export("note.md","note.html",rev)
        text = (self.root/"note.html").read_text()
        self.assertIn("<h1>Heading</h1>",text)
        self.assertIn("&lt;script&gt;",text)
        self.assertNotIn("<script>",text)

    def test_export_no_overwrite(self):
        rev = self.ws.create("note.md","hello")["revision"]
        self.ws.create("note.txt","keep")
        with self.assertRaises(FileExistsError):
            self.ws.export("note.md","note.txt",rev)
        self.assertEqual(self.ws.read("note.txt")["text"],"keep")

    def test_file_mode(self):
        self.ws.create("note.md","private")
        self.assertEqual((self.root/"note.md").stat().st_mode & 0o777,0o600)

    def test_path_escape(self):
        for name in ("../bad.md","/bad.md","a/../bad.md",".hidden.md","a//bad.md","a\\bad.md"):
            with self.assertRaises(DocumentError):
                self.ws.create(name,"no")

    def test_symlinks_and_hardlinks(self):
        with tempfile.TemporaryDirectory() as other:
            p = Path(other)/"secret.md"
            p.write_text("outside")
            (self.root/"link.md").symlink_to(p)
            (self.root/"dir").symlink_to(other, target_is_directory=True)
            os.link(p,self.root/"hard.md")
            for name in ("link.md","dir/secret.md","hard.md"):
                with self.assertRaises((OSError,DocumentError)):
                    self.ws.read(name)
            with self.assertRaises(OSError):
                self.ws.create("dir/out.md","no")
            self.assertEqual(p.read_text(),"outside")

    def test_fifo_and_untrusted_directory(self):
        os.mkfifo(self.root/"fifo.md")
        with self.assertRaises(DocumentError):
            self.ws.read("fifo.md")
        (self.root/"shared").mkdir(mode=0o777)
        (self.root/"shared").chmod(0o777)
        with self.assertRaises(DocumentError):
            self.ws.create("shared/a.md","no")

    def test_limits(self):
        with self.assertRaises(DocumentError):
            self.ws.create("big.md","x"*(formats.MAX_TEXT+1))
        with self.assertRaises(DocumentError):
            self.ws.create("control.md","\x00")

    def test_imported_office_read_only(self):
        entries = formats.docx_entries("hello")
        entries["word/document.xml"] = entries["word/document.xml"].replace("<w:r>","<w:r><w:rPr><w:b/></w:rPr>")
        p = self.root/"other.docx"
        p.write_bytes(formats.package(entries))
        p.chmod(0o600)
        item = self.ws.read("other.docx")
        self.assertEqual(item["text"],"hello")
        self.assertFalse(item["editable"])
        original = p.read_bytes()
        with self.assertRaises(DocumentError):
            self.ws.replace("other.docx",item["revision"],"hello","changed")
        self.assertEqual(p.read_bytes(),original)

    def test_xml_dtd_and_oversized_expansion(self):
        entries = formats.docx_entries("hello")
        entries["word/document.xml"] = '<!DOCTYPE a [<!ENTITY b "bad">]><a>&b;</a>'
        (self.root/"bad.docx").write_bytes(formats.package(entries))
        (self.root/"bad.docx").chmod(0o600)
        with self.assertRaises(DocumentError):
            self.ws.read("bad.docx")
        out = io.BytesIO()
        with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml",b"x"*(formats.MAX_FILE+1))
        (self.root/"bomb.docx").write_bytes(out.getvalue())
        (self.root/"bomb.docx").chmod(0o600)
        with self.assertRaises(DocumentError):
            self.ws.read("bomb.docx")

    def test_odt_expansion_limit(self):
        entries = formats.odt_entries("hello")
        entries["content.xml"] = entries["content.xml"].replace("hello",'<text:s text:c="524288"/><text:s/>')
        (self.root/"bad.odt").write_bytes(formats.package(entries,True))
        (self.root/"bad.odt").chmod(0o600)
        with self.assertRaises(DocumentError):
            self.ws.read("bad.odt")

    def test_mcp_page_revision(self):
        rev = self.ws.create("note.md","a"*20000)["revision"]
        first = dispatch(self.ws,"document_read",{"path":"note.md"},False)
        self.assertEqual(first["next_offset"],16384)
        page = dispatch(self.ws,"document_read",{"path":"note.md","offset":16384,"expected":rev},False)
        self.assertEqual(len(page["text"]),3616)
        self.ws.append("note.md",rev,"b")
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_read",{"path":"note.md","offset":16384,"expected":rev},False)

    def test_mcp_read_only_and_argument_validation(self):
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_create",{"path":"a.md","text":"x"},False)
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_read",{"path":"a.md","offset":True},False)

    def test_pdf_when_available(self):
        try:
            import reportlab
        except ImportError:
            self.skipTest("optional ReportLab not installed")
        rev = self.ws.create("note.md","# Heading\n###### Sixth\nCafé & <tag>")["revision"]
        self.ws.export("note.md","note.pdf",rev)
        self.assertTrue((self.root/"note.pdf").read_bytes().startswith(b"%PDF-"))
        rev = self.ws.create("unicode.md","中文")["revision"]
        with self.assertRaises(DocumentError):
            self.ws.export("unicode.md","unicode.pdf",rev)

    def test_cli(self):
        args = [sys.executable,"-m","documentor","--root",str(self.root)]
        result = subprocess.run(args+["create","cli.md"],input="test",text=True,capture_output=True,check=True)
        revision=json.loads(result.stdout)["revision"]
        result = subprocess.run(args+["replace","cli.md","--expected",revision],input='{"old":"test","new":"changed"}',text=True,capture_output=True,check=True)
        self.assertEqual(self.ws.read("cli.md")["text"],"changed")
        self.assertEqual(json.loads(result.stdout)["revision"],self.ws.read("cli.md")["revision"])

    def test_concurrent_writers(self):
        rev = self.ws.create("race.md","start")["revision"]
        args = [sys.executable,"-m","documentor","--root",str(self.root),"append","race.md","--expected",rev]
        processes = [subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(2)]
        for p in processes:
            p.stdin.write(" once")
            p.stdin.close()
            p.stdin = None
        for p in processes:
            p.communicate(timeout=10)
        self.assertEqual(sorted(p.returncode for p in processes),[0,1])
        self.assertEqual(self.ws.read("race.md")["text"],"start once")

    def test_mcp_stdio(self):
        def request(i,method,params):
            return {"jsonrpc":"2.0","id":i,"method":method,"params":params}
        msgs = [
            request(0,"tools/list",{}),
            request(1,"initialize",{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}),
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            request(2,"tools/list",{}),
            request(3,"tools/call",{"name":"document_create","arguments":{"path":"mcp.md","text":"Hello"}}),
            request(4,"tools/call",{"name":"document_read","arguments":{"path":"mcp.md"}}),
        ]
        result = subprocess.run([sys.executable,"-m","documentor","--root",str(self.root),"mcp","--allow-write","--allow-path","mcp.md","--allow-write-path","mcp.md"],input="\n".join(map(json.dumps,msgs))+"\n",text=True,capture_output=True,check=True)
        self.assertEqual(result.stderr,"")
        rows=list(map(json.loads,result.stdout.splitlines()))
        self.assertEqual(rows[0]["error"]["code"],-32002)
        self.assertEqual(rows[1]["result"]["protocolVersion"],"2025-06-18")
        self.assertEqual(len(rows[2]["result"]["tools"]),9)
        self.assertEqual(json.loads(rows[4]["result"]["content"][0]["text"])["text"],"Hello")

if __name__ == "__main__":
    unittest.main()
