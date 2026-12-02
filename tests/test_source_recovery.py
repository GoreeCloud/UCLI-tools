import hashlib
import importlib.util
import subprocess
import sys
import json
import tempfile
import unittest
from pathlib import Path
from documentor import formats,office_managed,structured_managed,source_recovery
from documentor.formats import DocumentError
from documentor.workspace import Workspace

class SourceRecovery(unittest.TestCase):
    def test_candidate_not_authoritative_and_original_preserved(self):
        for ext,text,part in ((".docx","# Original\n**Text**","word/document.xml"),(".odt","# Original\n**Text**","content.xml"),(".xlsx",json.dumps({"sheets":[{"name":"Sheet","rows":[["Item"],["Original"]]}]}),"xl/worksheets/sheet1.xml")):
            with self.subTest(ext=ext),tempfile.TemporaryDirectory() as d:
                ws=Workspace(d)
                try:
                    raw=(structured_managed.render if ext==".xlsx" else office_managed.render)(ext,text)
                    members=formats.archive(raw)
                    members[part]=members[part].replace(b"Original",b"External")
                    # ODT's first stored MIME member and bytes are preserved by package.
                    raw=formats.package(members,first_stored=ext==".odt")
                    src=Path(d)/("original"+ext);src.write_bytes(raw);src.chmod(0o600)
                    revision=hashlib.sha256(raw).hexdigest()
                    dest="candidate.txt" if ext==".xlsx" else "candidate.md"
                    preview=source_recovery.recover(ws,src.name,dest,revision)
                    self.assertFalse(preview["source_verified"])
                    self.assertFalse((Path(d)/dest).exists())
                    with self.assertRaises(DocumentError):
                        source_recovery.recover(ws,src.name,dest,revision,True)
                    with self.assertRaises(DocumentError):
                        source_recovery.recover(ws,src.name,dest,"0"*64)
                    result=source_recovery.recover(ws,src.name,dest,revision,True,True)
                    self.assertEqual(result["revision"],preview["revision"])
                    self.assertEqual((Path(d)/dest).read_text(),text)
                    self.assertEqual(src.read_bytes(),raw)
                    with self.assertRaises(DocumentError):
                        source_recovery.recover(ws,src.name,dest,revision,True,True)
                finally: ws.close()
    @unittest.skipUnless(importlib.util.find_spec("pptx"),"optional presentation dependency absent")
    def test_presentation_candidate(self):
        text=json.dumps({"slides":[{"title":"Original","body":["Text"]}]})
        raw=structured_managed.render(".pptx",text)
        members=formats.archive(raw)
        members["ppt/slides/slide1.xml"]=members["ppt/slides/slide1.xml"].replace(b"Original",b"External")
        raw=formats.package(members)
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"slide.pptx";src.write_bytes(raw);src.chmod(0o600)
            rev=hashlib.sha256(raw).hexdigest()
            cmd=[sys.executable,"-m","documentor","--root",d,"recover-source","slide.pptx","candidate.txt","--expected",rev]
            preview=subprocess.run(cmd,capture_output=True,text=True,check=True)
            assert json.loads(preview.stdout)["dry_run"]
            denied=subprocess.run(cmd+["--apply"],capture_output=True,text=True)
            assert denied.returncode!=0
            result=subprocess.run(cmd+["--apply","--accept-unverified-source"],capture_output=True,text=True,check=True)
            self.assertFalse(json.loads(result.stdout)["source_verified"])
            self.assertEqual((Path(d)/"candidate.txt").read_text(),text)
            self.assertEqual(src.read_bytes(),raw)

    def test_invalid_or_missing_source(self):
        with self.assertRaises(DocumentError):
            source_recovery.extract(".docx",formats.render(".docx","Plain"))
        members=formats.archive(office_managed.render(".docx","Original"))
        members[office_managed.PARTS[".docx"]]=b'<source xmlns="urn:goreecloud:documentor:managed-office:1" encoding="base64">%%%bad</source>'
        with self.assertRaises(DocumentError):
            source_recovery.extract(".docx",formats.package(members))
if __name__=="__main__": unittest.main()
