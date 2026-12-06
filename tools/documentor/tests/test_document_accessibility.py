import json
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path
from documentor import formats,workflows
from documentor.cli import dispatch
from documentor.formats import DocumentError
from documentor.style_profile import TOKENS, GC_UI_REF
from documentor.workspace import Workspace

class DocumentAccessibility(unittest.TestCase):
    def test_title_and_language_without_active_markup(self):
        text="@@@\n# Not a title\n@@@\n# **Café** & <tag>\n## Details\n| A | B |\n| --- | --- |\n| 1 | 2 |".replace("@",chr(96))
        html=formats.render(".html",text,language="fr").decode()
        self.assertIn('<html lang="fr">',html)
        self.assertIn("<title>Café &amp; &lt;tag&gt;</title>",html)
        self.assertIn('<th scope="col">A</th>',html)
        self.assertNotIn("<title>Not a title",html)
        self.assertNotIn("<script>",html)
        parts=formats.archive(formats.render(".epub",text,language="fr"))
        self.assertIn(b'xml:lang="fr" lang="fr"',parts["EPUB/document.xhtml"])
        self.assertIn(b"<dc:language>fr</dc:language>",parts["EPUB/package.opf"])
        self.assertIn("Café &amp; &lt;tag&gt;".encode(),parts["EPUB/nav.xhtml"])
        self.assertNotIn(b"<strong>",parts["EPUB/nav.xhtml"])
        self.assertIn(b'lang="en" xml:lang="en">Contents',parts["EPUB/nav.xhtml"])
        for p in ("EPUB/document.xhtml","EPUB/nav.xhtml","EPUB/package.opf"):
            formats.xml(parts[p])
    def test_invalid_language_and_nonapplicable_format(self):
        for value in ("", "en\" onclick=\"alert(1)", "en_US","x-private","en\n",1):
            with self.subTest(value=value),self.assertRaises(DocumentError):
                formats.render(".html","# Title",language=value)
        with self.assertRaises(DocumentError):
            formats.render(".docx","Text",language="fr")
        for lang in ("en","pt-BR","zh-Hant","es-419"):
            self.assertIn(f'lang="{lang}"'.encode(),formats.render(".html","Text",language=lang))
    def test_pinned_contrast(self):
        self.assertEqual(GC_UI_REF,"31513cd3fd72c760b4540cd864fd0e0d87446d95")
        def luminance(hexcode):
            v=[int(hexcode[i:i+2],16)/255 for i in (1,3,5)]
            v=[n/12.92 if n<=0.04045 else ((n+0.055)/1.055)**2.4 for n in v]
            return sum(a*b for a,b in zip(v,(.2126,.7152,.0722)))
        for bg in ("surface","surface-tonal"):
            contrast=(luminance(TOKENS[bg])+.05)/(luminance(TOKENS["text"])+.05)
            self.assertGreaterEqual(contrast,4.5)
        self.assertGreaterEqual((luminance(TOKENS["surface"])+.05)/(luminance(TOKENS["outline"])+.05),3)
        self.assertIn(b"max-width:74ch",formats.render(".html","Text"))
    def test_cli_language(self):
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                rev=ws.create("source.md","# Bonjour")["revision"]
            finally: ws.close()
            args=[sys.executable,"-m","documentor","--root",root,"export","source.md","out.html","--expected",rev,"--language","fr"]
            result=subprocess.run(args,capture_output=True,text=True,check=True)
            self.assertIn(b'lang="fr"',(Path(root)/"out.html").read_bytes())
            self.assertEqual(json.loads(result.stdout)["path"],"out.html")

    def test_export_scope_and_batch_validation(self):
        with tempfile.TemporaryDirectory() as root:
            ws=Workspace(root)
            try:
                rev=ws.create("source.md","# Bonjour")["revision"]
                args={"source":"source.md","target":"out.html","expected":rev,"language":"fr"}
                with self.assertRaises(DocumentError):
                    dispatch(ws,"document_export",args,True,{"source.md","out.html"},{"source.md"})
                dispatch(ws,"document_export",args,True,{"source.md","out.html"},{"out.html"})
                self.assertIn(b'lang="fr"',(Path(root)/"out.html").read_bytes())
                jobs=[{**args,"target":"next.epub"},{**args,"target":"bad.docx"}]
                with self.assertRaises(DocumentError): workflows.batch_export(ws,jobs,True)
                self.assertFalse((Path(root)/"next.epub").exists())
                self.assertTrue(workflows.batch_export(ws,jobs[:1],True)["complete"])
                self.assertIn(b"<dc:language>fr</dc:language>",formats.archive((Path(root)/"next.epub").read_bytes())["EPUB/package.opf"])
            finally: ws.close()

if __name__=="__main__": unittest.main()
