import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import formats,pdf_render
from documentor.formats import DocumentError
from documentor.workspace import Workspace

HAS_PDF=importlib.util.find_spec("reportlab") is not None
HAS_FONTS=all((pdf_render.FONT_DIR/f).is_file() for f in pdf_render.FONT_FILES.values())

@unittest.skipUnless(HAS_PDF,"optional ReportLab absent")
class PDFTests(unittest.TestCase):
    def test_unsupported_no_output(self):
        with tempfile.TemporaryDirectory() as d:
            ws=Workspace(d)
            try:
                for i,text in enumerate(("中文","🙂","مرحبا","Cafe\u0301","abc\u202e","x"*4097)):
                    src=f"input{i}.md"
                    rev=ws.create(src,text)["revision"]
                    with self.assertRaises(DocumentError):
                        ws.export(src,f"output{i}.pdf",rev)
                    self.assertFalse((Path(d)/f"output{i}.pdf").exists())
            finally: ws.close()

    def test_cp1252_without_font_and_missing_unicode_font(self):
        with patch.object(pdf_render,"FONT_DIR",Path("/nonexistent-font-directory")):
            self.assertTrue(formats.render(".pdf","Café & <tag>").startswith(b"%PDF-"))
            with self.assertRaises(DocumentError):
                formats.render(".pdf","Ελληνικά")

    @unittest.skipUnless(HAS_FONTS,"trusted system fonts absent")
    def test_embedded_unicode_and_determinism(self):
        text="# Ελληνικά\nČeský jazyk\nПривет Café"
        a=formats.render(".pdf",text)
        b=formats.render(".pdf",text)
        self.assertEqual(a,b)
        self.assertIn(b"/FontFile2",a)
        self.assertIn(b"/ToUnicode",a)
        self.assertIn(b"Bitstream",a)
        self.assertTrue(a.startswith(b"%PDF-"))

if __name__=="__main__": unittest.main()
