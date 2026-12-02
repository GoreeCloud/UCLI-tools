import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import workflows
from documentor.cli import dispatch,tools
from documentor.formats import DocumentError
from documentor.workspace import Workspace

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.ws=Workspace(self.root)
        self.rev=self.ws.create("a.md","# Café\nCafé 🙂 café")["revision"]
        self.template=self.ws.create("template.txt","# {{title}}\n{{body}}\n{{title}}")["revision"]
    def tearDown(self):
        self.ws.close()
        self.temp.cleanup()

    def test_custom_inert_and_revision(self):
        args=dict(path="out.md",source="template.txt",expected=self.template,values={"title":"New","body":"{{title}} {__class__}"})
        result=workflows.custom_template(self.ws,**args)
        self.assertEqual(result["source_revision"],self.template)
        self.assertEqual(self.ws.read("out.md")["text"],"# New\n{{title}} {__class__}\nNew")
        with self.assertRaises(FileExistsError): workflows.custom_template(self.ws,**args)
        with self.assertRaises(DocumentError): workflows.custom_template(self.ws,**{**args,"path":"new.md","expected":"wrong"})
        self.assertFalse((self.root/"new.md").exists())
        for values in ({},{"title":"x","body":1},{"title":"x","body":"y","extra":"z"}):
            with self.assertRaises(DocumentError): workflows.custom_render("{{title}} {{body}}",values)
        with self.assertRaises(DocumentError): workflows.custom_render("{{x}}"*1000,{"x":"x"*1000})

    def test_search_offsets_limits_and_scope(self):
        result=workflows.search(self.ws,["a.md"],"Café",1)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["matches"],[{"path":"a.md","revision":self.rev,"offset":2,"end":6}])
        self.assertEqual(len(workflows.search(self.ws,["a.md"],"Café")["matches"]),2)
        self.assertEqual(len(workflows.search(self.ws,["a.md"],"café")["matches"]),1)
        with self.assertRaises(DocumentError): workflows.search(self.ws,["a.md","a.md"],"a")
        with self.assertRaises(DocumentError): workflows.search(self.ws,["a.md"],"")
        with self.assertRaises(DocumentError): dispatch(self.ws,"document_search",{"paths":["a.md","template.txt"],"query":"Café"},False,{"a.md"},None,True)
        with self.assertRaises(DocumentError): dispatch(self.ws,"document_search",{"paths":["a.md"],"query":"Café"},False,None,None,True)
        self.assertEqual(len(tools(False)),3)
        self.assertEqual(len(tools(False,False,True)),4)

    def test_batch_preview_and_apply(self):
        jobs=[dict(source="a.md",target="out.html",expected=self.rev),dict(source="a.md",target="out.docx",expected=self.rev,managed=True)]
        result=workflows.batch_export(self.ws,jobs)
        self.assertTrue(result["dry_run"])
        self.assertFalse(result["atomic_batch"])
        self.assertFalse((self.root/"out.html").exists())
        actual=workflows.batch_export(self.ws,jobs,True)
        self.assertTrue(actual["complete"])
        self.assertEqual([r["status"] for r in actual["outputs"]],["verified","verified"])
        self.assertEqual(self.ws.read("out.docx")["text"],self.ws.read("a.md")["text"])
        with self.assertRaises(DocumentError): workflows.batch_export(self.ws,jobs,True)

    def test_late_preflight_failure_no_outputs(self):
        jobs=[dict(source="a.md",target="good.html",expected=self.rev),dict(source="a.md",target="bad.xlsx",expected=self.rev)]
        with self.assertRaises(DocumentError): workflows.batch_export(self.ws,jobs,True)
        self.assertFalse((self.root/"good.html").exists())
        jobs[1]["target"]="good.html"
        with self.assertRaises(DocumentError): workflows.batch_export(self.ws,jobs,True)

    def test_partial_batch_reports_without_deleting(self):
        jobs=[dict(source="a.md",target=f"out{i}.html",expected=self.rev) for i in range(3)]
        original=self.ws.write
        count=0
        def write(fd,name,data,replace=False):
            nonlocal count
            count+=1
            if count==2: raise OSError("simulated")
            return original(fd,name,data,replace)
        with patch.object(self.ws,"write",side_effect=write):
            result=workflows.batch_export(self.ws,jobs,True)
        self.assertFalse(result["complete"])
        self.assertEqual([r["status"] for r in result["outputs"]],["verified","uncertain","not_attempted"])
        self.assertTrue((self.root/"out0.html").exists())
        self.assertFalse((self.root/"out2.html").exists())

    def test_nested_mcp_paths_checked_before_io(self):
        jobs=[dict(source="a.md",target="out.html",expected=self.rev),dict(source="template.txt",target="other.html",expected=self.template)]
        with self.assertRaises(DocumentError):
            dispatch(self.ws,"document_batch_export",{"jobs":jobs,"apply":True},True,{"a.md","out.html","template.txt","other.html"},{"out.html"},True)
        self.assertFalse((self.root/"out.html").exists())
        args=dict(path="out.md",source="template.txt",expected=self.template,values={"title":"a","body":"b"})
        with self.assertRaises(DocumentError): dispatch(self.ws,"document_custom_template",args,True,{"template.txt","out.md"},set(),True)
        with self.assertRaises(DocumentError): dispatch(self.ws,"document_custom_template",args,True,{"template.txt","out.md"},{"out.md"},False)

if __name__=="__main__": unittest.main()
