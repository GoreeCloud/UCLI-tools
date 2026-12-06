import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import cloud, formats, templates
from documentor.cli import dispatch
from documentor.workspace import Workspace
from documentor.formats import DocumentError

class V03(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.ws=Workspace(self.root)
    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def test_all_templates(self):
        for spec in templates.catalog()["templates"]:
            name=spec["name"]
            values={key:"Example "+key for key in spec["fields"]}
            r=self.ws.create_template(name+".md",name,values)
            self.assertTrue(self.ws.read(name+".md")["text"].startswith("# Example title"))
            self.assertEqual(self.ws.read(name+".md")["revision"],r["revision"])
    def test_template_no_recursive_expansion(self):
        values=dict(title="Example",recipient="Friend",sender="Me",body="{sender} <script>")
        self.assertIn("{sender} <script>",templates.render("letter",values))
        for bad in (dict(values,extra="x"),dict(values,title="a\nb"),dict(values,body=123)):
            with self.assertRaises(DocumentError):
                templates.render("letter",bad)
    def test_template_scope_and_collision(self):
        values=dict(title="Example",recipient="Friend",sender="Me",body="Body")
        args={"path":"a.md","template":"letter","values":values}
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_create_template",args,True,{"b.md"},None)
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_create_template",args,False)
        dispatch(self.ws,"document_create_template",args,True,{"a.md"},{"a.md"})
        with self.assertRaises(FileExistsError):
            dispatch(self.ws,"document_create_template",args,True,{"a.md"},{"a.md"})
        with self.assertRaises(DocumentError):
            self.ws.create_template("a.docx","letter",values)

    def test_rich_office_native_elements_and_readonly(self):
        text="# Title\n**Bold** and *italic* and `code`\n- item\n2. second\n> Quote\n| Name | Value |\n| --- | --- |\n| Café | <tag> |\n```\n**literal**\n```\n"
        rev=self.ws.create("source.md",text)["revision"]
        for ext in ("docx","odt"):
            path="rich."+ext
            self.ws.export("source.md",path,rev,rich=True)
            members=formats.archive((self.root/path).read_bytes())
            xml=members["word/document.xml" if ext=="docx" else "content.xml"]
            formats.xml(xml)
            for token in ((b"<w:tbl>",b"<w:b/>",b"<w:i/>",b"&lt;tag&gt;") if ext=="docx" else (b"<table:table ",b'text:style-name="Strong"',b'text:style-name="Emphasis"',b"&lt;tag&gt;")):
                self.assertIn(token,xml)
            current=self.ws.read(path)
            self.assertFalse(current["editable"])
            self.assertIn("Café",current["text"])
            with self.assertRaises(DocumentError):
                self.ws.replace(path,current["revision"],"Café","Tea")
            self.assertEqual(self.ws.read("source.md")["text"],text)
    def test_rich_requires_markdown_and_office_target(self):
        rev=self.ws.create("a.txt","Text")["revision"]
        with self.assertRaises(DocumentError):
            self.ws.export("a.txt","x.docx",rev,rich=True)
        rev=self.ws.create("a.md","Text")["revision"]
        with self.assertRaises(DocumentError):
            self.ws.export("a.md","x.html",rev,rich=True)
        self.assertFalse((self.root/"x.html").exists())
    def test_rich_mcp_authorization(self):
        rev=self.ws.create("a.md","**Text**")["revision"]
        args=dict(source="a.md",target="a.docx",expected=rev,rich=True)
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_export",args,True,{"a.md","a.docx"},{"a.md"})
        dispatch(self.ws,"document_export",args,True,{"a.md","a.docx"},{"a.docx"})
        self.assertFalse(self.ws.read("a.docx")["editable"])
    def test_cloud_path_and_helper_rejection(self):
        for path in ("../a.md","/a.md","x//a.md",".hidden/a.md","x.pdf","x\\a.md"):
            with self.assertRaises(DocumentError):
                cloud.path_check(path)
        with self.assertRaises(DocumentError):
            cloud.helper_check("relative")
    def metadata(self,text="Café\nOriginal",etag='"abc"'):
        raw=text.encode()
        return dict(text=text,etag=etag,file_id="id",sha256=hashlib.sha256(raw).hexdigest(),size=len(raw))
    def test_cloud_preview_no_mutation(self):
        data=self.metadata()
        with patch.object(cloud,"call",return_value=data) as call:
            result=cloud.replace("/helper","a.md",data["sha256"],data["etag"],"id","Original","New")
            self.assertTrue(result["dry_run"])
            self.assertEqual(call.call_count,1)
            self.assertEqual(call.call_args.args[2],"opencloud_read")
    def test_cloud_write_revision_and_readback(self):
        old=self.metadata()
        new=self.metadata("Café\nNew",'"def"')
        with patch.object(cloud,"call",side_effect=[old,{},new]) as call:
            result=cloud.replace("/helper","a.md",old["sha256"],old["etag"],"id","Original","New",True)
            self.assertTrue(result["verified"])
            self.assertEqual(result["etag"],new["etag"])
            args=call.call_args_list[1]
            self.assertEqual(args.args[2],"opencloud_patch_text")
            self.assertEqual(args.args[3]["start"],"5")
            self.assertEqual(args.args[3]["etag"],old["etag"])
            self.assertTrue(args.kwargs["writable"])
    def test_cloud_revision_conflicts_and_metadata(self):
        data=self.metadata()
        with patch.object(cloud,"call",return_value=data) as call:
            with self.assertRaises(DocumentError):
                cloud.replace("/helper","a.md","bad",data["etag"],"id","Original","New",True)
            self.assertEqual(call.call_count,1)
        for broken in (dict(data,etag='W/"abc"'),dict(data,sha256="wrong"),dict(data,size=0),dict(data,file_id="")):
            with patch.object(cloud,"call",return_value=broken):
                with self.assertRaises(DocumentError):
                    cloud.read("/helper","a.md")
    def test_cloud_readback_mismatch(self):
        old=self.metadata()
        with patch.object(cloud,"call",side_effect=[old,{},old]):
            with self.assertRaises(DocumentError):
                cloud.replace("/helper","a.md",old["sha256"],old["etag"],"id","Original","New",True)

if __name__=="__main__":
    unittest.main()
