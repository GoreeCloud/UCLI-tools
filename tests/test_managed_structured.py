"""Exact-source managed workbook/presentation regression tests."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from documentor import formats, structured_managed, workflows
from documentor.cli import dispatch
from documentor.formats import DocumentError
from documentor.workspace import Workspace

XLSX=json.dumps({"sheets":[{"name":"Budget","rows":[["Item","Amount"],["Food",12],["Savings",8],["Total",{"calculation":{"op":"sum","refs":["B2","B3"]}}]],"chart":{"type":"bar","title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}]},ensure_ascii=False,indent=2)
PPTX=json.dumps({"slides":[{"title":"Plan","body":["Food","Café 中文 🙂"]},{"title":"Next","body":[]}]},ensure_ascii=False,indent=2)

class ManagedStructuredTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.ws=Workspace(self.root,history_enabled=True)
    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()
    def exercise(self,ext,source):
        name="managed"+ext
        rev=self.ws.create(name,source,managed=True)["revision"]
        raw=(self.root/name).read_bytes()
        self.assertEqual(self.ws.read(name)["text"],source)
        self.assertTrue(self.ws.read(name)["editable"])
        preview=self.ws.replace(name,rev,"Food","Travel",True)
        self.assertEqual((self.root/name).read_bytes(),raw)
        result=self.ws.replace(name,rev,"Food","Travel")
        self.assertEqual(result["revision"],preview["revision"])
        self.assertEqual(self.ws.read(name)["text"],source.replace("Food","Travel"))
        self.assertEqual(self.ws.revisions(name)["snapshots"][0]["revision"],rev)
        with self.assertRaises(DocumentError):
            self.ws.replace(name,rev,"Travel","Other")
        self.ws.restore(name,result["revision"],rev)
        self.assertEqual((self.root/name).read_bytes(),raw)
        # Ordinary distribution removes the embedded authoring source.
        self.ws.export(name,"distribution"+ext,rev)
        self.assertNotIn(structured_managed.PART,formats.archive((self.root/("distribution"+ext)).read_bytes()))
        with self.assertRaises(DocumentError):
            self.ws.read("distribution"+ext)
        self.ws.export(name,"source.txt",rev)
        self.assertEqual((self.root/"source.txt").read_text(),source)
    def test_workbook_roundtrip(self):
        self.exercise(".xlsx",XLSX)
    @unittest.skipUnless(importlib.util.find_spec("pptx"),"optional presentation dependency absent")
    def test_presentation_roundtrip(self):
        self.exercise(".pptx",PPTX)
    def test_legacy_prefix_package_and_compatible_render(self):
        for ext,source in ((".xlsx",XLSX),(".pptx",PPTX)):
            if ext==".pptx" and not importlib.util.find_spec("pptx"):
                continue
            old=structured_managed.render(ext,source,legacy_prefix=True)
            new=structured_managed.render(ext,source)
            self.assertNotEqual(old,new)
            self.assertEqual(formats.read(ext,old),(source,True))
            self.assertEqual(formats.read(ext,new),(source,True))
            members=formats.archive(new)
            self.assertIn(b'<Types xmlns=',members["[Content_Types].xml"])
            self.assertIn(b'<Relationships xmlns=',members[structured_managed.TYPES[ext]])
            p=self.root/("legacy"+ext);p.write_bytes(old);p.chmod(0o600)
            import hashlib
            revision=hashlib.sha256(old).hexdigest()
            self.ws.append(p.name,revision,"")
            self.assertEqual(p.read_bytes(),old)
            result=self.ws.replace(p.name,revision,"Food","Travel")
            self.assertEqual(formats.read(ext,p.read_bytes()),(source.replace("Food","Travel"),True))
            self.ws.restore(p.name,result["revision"],revision)
            self.assertEqual(p.read_bytes(),old)

    def test_tampering_fails_closed(self):
        raw=structured_managed.render(".xlsx",XLSX)
        members=formats.archive(raw)
        for changed in ({**members,"xl/worksheets/sheet1.xml":members["xl/worksheets/sheet1.xml"].replace(b"Food",b"Other")},
                        {**members,"extra.xml":b"<other/>"},
                        {**members,structured_managed.PART:b"<invalid/>"}):
            p=self.root/"modified.xlsx"
            p.write_bytes(formats.package(changed))
            before=p.read_bytes()
            import hashlib
            rev=hashlib.sha256(before).hexdigest()
            with self.assertRaises(DocumentError): self.ws.read(p.name)
            with self.assertRaises(DocumentError): self.ws.replace(p.name,rev,"Food","New")
            self.assertEqual(p.read_bytes(),before)
    def test_invalid_source_no_mutation(self):
        with self.assertRaises(DocumentError): self.ws.create("invalid.xlsx","{}",managed=True)
        self.assertFalse((self.root/"invalid.xlsx").exists())
        with self.assertRaises(DocumentError): self.ws.create("unmanaged.xlsx",XLSX)
        rev=self.ws.create("valid.xlsx",XLSX,managed=True)["revision"]
        before=(self.root/"valid.xlsx").read_bytes()
        with self.assertRaises(DocumentError): self.ws.append("valid.xlsx",rev,"invalid")
        self.assertEqual((self.root/"valid.xlsx").read_bytes(),before)
        self.assertEqual(self.ws.revisions("valid.xlsx")["snapshots"],[])
    def test_scoped_and_batch_export(self):
        rev=self.ws.create("input.txt",XLSX)["revision"]
        args={"source":"input.txt","target":"managed.xlsx","expected":rev,"managed":True}
        with self.assertRaises(DocumentError): dispatch(self.ws,"document_export",args,True,{"input.txt","managed.xlsx"},{"input.txt"})
        result=workflows.batch_export(self.ws,[args],True)
        self.assertTrue(result["complete"])
        self.assertEqual(self.ws.read("managed.xlsx")["text"],XLSX)
        with self.assertRaises(FileExistsError): self.ws.export("input.txt","managed.xlsx",rev,managed=True)

if __name__=="__main__": unittest.main()
