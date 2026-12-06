import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from documentor import formats,office_managed
from documentor.cli import dispatch
from documentor.workspace import Workspace
from documentor.formats import DocumentError

TEXT="# Family plan\n\n**Bold** and *italic* and @code@\n- Item\n> Quote\n| Name | Value |\n| --- | --- |\n| Café | 中文 🙂 |\n@@@\n**literal**\n@@@\n  \t\n".replace("@",chr(96))

class ManagedOffice(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.ws=Workspace(self.root,history_enabled=True)
    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def test_native_rich_roundtrip_patch_restore(self):
        for ext in (".docx",".odt"):
            with self.subTest(ext=ext):
                p="rich"+ext
                created=self.ws.create(p,TEXT,managed=True)
                raw=(self.root/p).read_bytes()
                self.assertEqual(self.ws.read(p)["text"],TEXT)
                self.assertTrue(self.ws.read(p)["editable"])
                edits=[{"old":"Café","new":"Tea"},{"old":"**Bold**","new":"**New bold**"}]
                preview=self.ws.patch(p,created["revision"],edits,True)
                self.assertEqual((self.root/p).read_bytes(),raw)
                self.assertEqual(self.ws.revisions(p)["snapshots"],[])
                applied=self.ws.patch(p,created["revision"],edits)
                self.assertEqual(applied["revision"],preview["revision"])
                self.assertEqual(self.ws.read(p)["text"],TEXT.replace("Café","Tea").replace("**Bold**","**New bold**"))
                members=formats.archive((self.root/p).read_bytes())
                body=members["word/document.xml" if ext==".docx" else "content.xml"]
                self.assertIn(b"<w:tbl>" if ext==".docx" else b"<table:table ",body)
                self.assertIn(b"<w:b/>" if ext==".docx" else b'text:style-name="Strong"',body)
                self.assertIn(b"New bold" if ext==".docx" else b'New<text:s text:c="1"/>bold',body)
                with self.assertRaises(DocumentError):
                    self.ws.replace(p,created["revision"],"Tea","Water")
                self.ws.restore(p,applied["revision"],created["revision"])
                self.assertEqual((self.root/p).read_bytes(),raw)

    def test_tampered_visible_body_or_source_is_never_editable(self):
        for ext in (".docx",".odt"):
            original=formats.archive(office_managed.render(ext,TEXT))
            body="word/document.xml" if ext==".docx" else "content.xml"
            source=office_managed.PARTS[ext]
            for changes in ({body:original[body].replace(b"Bold",b"Different")},
                            {source:original[source].replace(b"encoding=",b"unknown=")},
                            {"extra.xml":b"<extra/>"}):
                members={**original,**changes}
                raw=formats.package({k:v.decode() for k,v in members.items()},first_stored=ext==".odt")
                text,editable=formats.read(ext,raw)
                self.assertFalse(editable)
                self.assertNotEqual(text,TEXT)

    def test_export_and_mcp_permission(self):
        rev=self.ws.create("source.md",TEXT)["revision"]
        args={"source":"source.md","target":"a.docx","expected":rev,"managed":True}
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_export",args,True,{"source.md","a.docx"},{"source.md"})
        result=dispatch(self.ws,"document_export",args,True,{"source.md","a.docx"},{"a.docx"})
        self.assertEqual(self.ws.read("a.docx")["text"],TEXT)
        out=self.ws.export("a.docx","restored.md",result["revision"])
        self.assertEqual((self.root/"restored.md").read_text(),TEXT)
        with self.assertRaises(DocumentError):
            self.ws.export("source.md","bad.docx",rev,rich=True,managed=True)
        with self.assertRaises(DocumentError):
            self.ws.create("bad.txt",TEXT,managed=True)
        with self.assertRaises(FileExistsError):
            self.ws.create("a.docx",TEXT,managed=True)

    def test_empty_source_and_noop(self):
        for ext in (".docx",".odt"):
            p="empty"+ext
            r=self.ws.create(p,"",managed=True)
            self.assertEqual(self.ws.read(p)["text"],"")
            self.assertTrue(self.ws.read(p)["editable"])
            result=self.ws.append(p,r["revision"],"")
            self.assertFalse(result["changed"])
            self.assertEqual(result["revision"],r["revision"])
            self.assertEqual(self.ws.revisions(p)["snapshots"],[])

    def test_cli_create_and_edit(self):
        def command(*args,data=None):
            r=subprocess.run([sys.executable,"-m","documentor","--root",str(self.root),*args],
                             input=data,text=True,capture_output=True,check=True)
            return json.loads(r.stdout)
        r=command("create","cli.docx","--managed",data=TEXT)
        edited=command("replace","cli.docx","--expected",r["revision"],data=json.dumps({"old":"Family plan","new":"New plan"}))
        self.assertEqual(command("read","cli.docx")["text"],TEXT.replace("Family plan","New plan"))
        self.assertTrue(edited["changed"])

if __name__=="__main__":
    unittest.main()
