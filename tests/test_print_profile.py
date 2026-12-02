"""Verify native print mapping and frozen managed renderer compatibility."""
import hashlib
import json
import unittest
from documentor import formats,office_managed,office_rich
from documentor.style_profile import TOKENS

SOURCE="# Family plan\n\n**Bold** and *italic*\n| Name | Value |\n| --- | --- |\n| Café | Example |\n"
# Member map digests captured from the previously merged v0.20 renderer.
LEGACY={".docx":"ddae33bff934c62744eed1b62cccb5ad81a009695de741cc98eb4166630d271f",
        ".odt":"c3894f6dd44517b03ba13b608472cff4c5c638fa4f271f8790edf92d80efc8db"}

class PrintProfileTests(unittest.TestCase):
    def test_native_profile(self):
        word=formats.archive(office_rich.render(".docx",SOURCE))
        self.assertIn(b'w:line="372" w:lineRule="auto"',word["word/styles.xml"])
        self.assertIn(b'w:color w:val="202020"',word["word/styles.xml"])
        self.assertIn(b'w:sz w:val="24"',word["word/styles.xml"])
        self.assertIn(b'w:color="707070"',word["word/document.xml"])
        odt=formats.archive(office_rich.render(".odt",SOURCE))
        self.assertIn(b'fo:line-height="155%"',odt["content.xml"])
        self.assertIn(b'fo:color="#202020"',odt["content.xml"])
        self.assertIn(b'fo:border="0.5pt solid #707070"',odt["content.xml"])
        self.assertIn(b'fo:font-size="12pt"',odt["content.xml"])
        for members in (word,odt):
            for name,raw in members.items():
                if name.endswith((".xml",".rels")):
                    formats.xml(raw)
        for ext in LEGACY:
            text,editable=formats.read(ext,office_rich.render(ext,SOURCE))
            self.assertFalse(editable)
            self.assertIn("Café",text)
    def test_frozen_managed_members(self):
        for ext,expected in LEGACY.items():
            raw=office_managed.render(ext,SOURCE)
            mapping={k:hashlib.sha256(v).hexdigest() for k,v in formats.archive(raw).items()}
            self.assertEqual(hashlib.sha256(json.dumps(mapping,sort_keys=True).encode()).hexdigest(),expected)
            self.assertEqual(formats.read(ext,raw),(SOURCE,True))
            self.assertNotEqual(raw,office_rich.render(ext,SOURCE))

if __name__=="__main__": unittest.main()
