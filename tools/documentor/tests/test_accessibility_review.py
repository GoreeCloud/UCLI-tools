import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from documentor.accessibility import review
from documentor.formats import DocumentError
from documentor.workspace import Workspace

class AccessibilityReview(unittest.TestCase):
    def test_semantic_review_no_content_or_changes(self):
        with tempfile.TemporaryDirectory() as d:
            ws=Workspace(d,history_enabled=True)
            try:
                source="@@@\n# Fenced private text\n@@@\n## Private heading\n#### Detail\n### \n| Label | |\n| --- | --- |\n".replace("@",chr(96))
                rev=ws.create("sample.md",source)["revision"]
                result=review(ws,"sample.md",rev)
                self.assertEqual(result["findings"],{"language_not_explicit":1,"missing_nonempty_h1":1,"first_heading_not_h1":1,"heading_level_jump":1,"empty_heading":1,"empty_column_header":1,"header_only_table":1})
                self.assertEqual(result["headings"],3)
                self.assertFalse(result["certified"])
                self.assertNotIn("Private",json.dumps(result))
                self.assertEqual((Path(d)/"sample.md").read_text(),source)
                self.assertEqual(ws.revisions("sample.md")["snapshots"],[])
            finally:ws.close()
    def test_good_structure_stale_revision_and_scope(self):
        with tempfile.TemporaryDirectory() as d:
            ws=Workspace(d)
            try:
                rev=ws.create("sample.md","# Title\n## Details\n| Name | Amount |\n| --- | --- |\n| Food | 12 |")["revision"]
                self.assertEqual(review(ws,"sample.md",rev,"en")["findings"],{})
                for path,expected,lang in (("sample.md","0"*64,"en"),("sample.md",rev,'en" onclick="bad'),("../sample.md",rev,"en"),("sample.txt",rev,"en")):
                    with self.subTest(path=path,lang=lang),self.assertRaises(DocumentError):
                        review(ws,path,expected,lang)
                self.assertEqual(review(ws,"sample.md",rev)["findings"],{"language_not_explicit":1})
                empty=ws.create("empty.md","Plain text")["revision"]
                self.assertEqual(review(ws,"empty.md",empty,"en")["findings"],{"missing_heading":1,"missing_nonempty_h1":1})
                result=subprocess.run([sys.executable,"-m","documentor","--root",d,"check-accessibility","sample.md","--expected",rev,"--language","en"],capture_output=True,text=True,check=True)
                self.assertEqual(json.loads(result.stdout)["findings"],{})
            finally:ws.close()

if __name__=="__main__": unittest.main()
