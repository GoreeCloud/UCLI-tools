import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from documentor import formats
from documentor.cli import dispatch
from documentor.formats import DocumentError
from documentor.workspace import Workspace

WORKBOOK={"sheets":[{"name":"Budget & plan","rows":[["Name","Value","Flag"],["=1+1",12.25,True],["https://example.invalid",None,False],["Café 中文 🙂",123,"0012"]]},{"name":"Other","rows":[["Note"],["<tag>"]]}]}
DECK={"slides":[{"title":"Family plan","body":["First step","Café 中文 🙂"]},{"title":"Next steps","body":[]}]}

class StructuredOffice(unittest.TestCase):
    def test_xlsx_native_and_safe(self):
        raw=formats.render(".xlsx",json.dumps(WORKBOOK))
        parts=formats.archive(raw)
        sheet=formats.xml(parts["xl/worksheets/sheet1.xml"])
        ns={"x":"http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
        cells={c.get("r"):c for c in sheet.findall(".//x:c",ns)}
        self.assertEqual(cells["A2"].get("t"),"inlineStr")
        self.assertEqual(cells["A2"].find(".//x:t",ns).text,"=1+1")
        self.assertEqual(cells["B2"].find("x:v",ns).text,"12.25")
        self.assertEqual(cells["C2"].get("t"),"b")
        self.assertEqual(cells["A4"].find(".//x:t",ns).text,"Café 中文 🙂")
        self.assertEqual(cells["C4"].find(".//x:t",ns).text,"0012")
        self.assertFalse(sheet.findall(".//x:f",ns))
        self.assertFalse(sheet.findall(".//x:hyperlink",ns))
        self.assertEqual(sheet.find(".//x:pane",ns).get("state"),"frozen")
        for name,data in parts.items():
            if name.endswith((".xml",".rels")):
                root=formats.xml(data)
                self.assertFalse(any(e.get("TargetMode")=="External" for e in root.iter()))
        self.assertEqual(len(parts),7)
        self.assertEqual(raw,formats.render(".xlsx",json.dumps(WORKBOOK)))
        with self.assertRaises(DocumentError): formats.read(".xlsx",raw)

    def test_xlsx_schema_and_limits(self):
        invalid=[{"sheets":[]},{"sheets":[{"name":"Bad/Name","rows":[[1]]}]},
                 {"sheets":[{"name":"a","rows":[[1]]},{"name":"A","rows":[[2]]}]},
                 {"sheets":[{"name":"a","rows":[[1],[1,2]]}]},
                 {"sheets":[{"name":"a","rows":[[{"formula":"=1+1"}]]}]},
                 {"sheets":[{"name":"a","rows":[[1234567890123456]]}]},
                 {"sheets":[{"name":"a","rows":[[float("inf")]]}]},
                 {"sheets":[{"name":"a","rows":[["x"*32768]]}]},
                 {"sheets":[{"name":"a","rows":[["_x000D_"]]}]},
                 {"sheets":[{"name":"_x005F_","rows":[[1]]}]},
                 {"sheets":[{"name":"a","rows":[[0]*64]*251}]}]
        for obj in invalid:
            with self.subTest(case=str(obj)[:100]):
                with self.assertRaises(DocumentError): formats.render(".xlsx",json.dumps(obj))
        with self.assertRaises(DocumentError): formats.render(".xlsx",'{"sheets":[],"sheets":[]}')

    def test_xlsx_mcp_export_scope_and_revision(self):
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                rev=ws.create("source.txt",json.dumps(WORKBOOK))["revision"]
                args={"source":"source.txt","target":"budget.xlsx","expected":rev}
                with self.assertRaises(DocumentError):
                    dispatch(ws,"document_export",args,True,{"source.txt","budget.xlsx"},{"source.txt"})
                with self.assertRaises(DocumentError):
                    ws.export("source.txt","budget.xlsx","stale")
                result=dispatch(ws,"document_export",args,True,{"source.txt","budget.xlsx"},{"budget.xlsx"})
                self.assertEqual(result["source_revision"],rev)
                raw=(Path(root)/"budget.xlsx").read_bytes()
                self.assertEqual(raw,formats.render(".xlsx",json.dumps(WORKBOOK)))
                with self.assertRaises(FileExistsError): ws.export("source.txt","budget.xlsx",rev)
                with self.assertRaises(DocumentError): ws.read("budget.xlsx")
            finally: ws.close()

    def test_deck_invalid_source(self):
        for obj in ({"slides":[]},{"slides":[{"title":"x","body":["a"]*7}]},
                    {"slides":[{"title":"x","body":["a"*101]}]},
                    {"slides":[{"title":"","body":[]}]},
                    {"slides":[{"title":"x","body":[],"url":"https://example.invalid"}]}):
            with self.assertRaises(DocumentError): formats.render(".pptx",json.dumps(obj))

    @unittest.skipUnless(importlib.util.find_spec("pptx"),"optional presentation dependency absent")
    def test_deck_native_editable_shapes(self):
        raw=formats.render(".pptx",json.dumps(DECK))
        parts=formats.archive(raw)
        ns={"a":"http://schemas.openxmlformats.org/drawingml/2006/main","p":"http://schemas.openxmlformats.org/presentationml/2006/main"}
        slide=formats.xml(parts["ppt/slides/slide1.xml"])
        self.assertEqual([e.text for e in slide.findall(".//a:t",ns)],["Family plan","First step","Café 中文 🙂"])
        self.assertEqual(len(slide.findall(".//p:sp",ns)),2)
        pres=formats.xml(parts["ppt/presentation.xml"])
        self.assertEqual(len(pres.findall(".//p:sldId",ns)),2)
        for name,data in parts.items():
            if name.endswith(".rels"):
                self.assertFalse(any(e.get("TargetMode")=="External" for e in formats.xml(data)))
        with self.assertRaises(DocumentError): formats.read(".pptx",raw)
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                rev=ws.create("slides.txt",json.dumps(DECK))["revision"]
                args={"source":"slides.txt","target":"deck.pptx","expected":rev}
                with self.assertRaises(DocumentError):
                    dispatch(ws,"document_export",args,True,{"slides.txt","deck.pptx"},{"slides.txt"})
                dispatch(ws,"document_export",args,True,{"slides.txt","deck.pptx"},{"deck.pptx"})
                original=(Path(root)/"deck.pptx").read_bytes()
                with self.assertRaises(FileExistsError): ws.export("slides.txt","deck.pptx",rev)
                self.assertEqual((Path(root)/"deck.pptx").read_bytes(),original)
            finally: ws.close()

if __name__=="__main__": unittest.main()
