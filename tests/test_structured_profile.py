"""Native derivative styles must not change managed-v1 package members."""
import hashlib
import importlib.util
import json
import unittest
from documentor import formats,structured_managed

BOOK=json.dumps({"sheets":[{"name":"Budget","rows":[["Item","Value"],["Food",12],["Savings",8]],"chart":{"type":"bar","title":"Budget","categories":["A2","A3"],"values":["B2","B3"]}}]})
DECK=json.dumps({"slides":[{"title":"Family plan","body":["First step","Café 中文 🙂"]},{"title":"Next steps","body":[]}]})
LEGACY={
    ".xlsx":("10b94794e3d91e9ef287b13034db3eeab14122d4ea536048e4a0dae1fda96e72","7d82b1790b7838db4c6c5f0b137c5a5e22c19e40852a927acb605d94d3276655"),
    ".pptx":("8516589f400b474f3d6d56c26cc85c862c421a695429b0d8675d7a45231af9c1","1c79127ead8492f1eadbcc3b04b81ad76d66120cf00e6101657c3bf4dca6f5ac"),
}
def frozen(ext,source):
    for legacy in (False,True):
        raw=structured_managed.render(ext,source,legacy_prefix=legacy)
        members=formats.archive(raw)
        hashes={k:hashlib.sha256(v).hexdigest() for k,v in members.items()}
        assert hashlib.sha256(json.dumps(hashes,sort_keys=True).encode()).hexdigest()==LEGACY[ext][legacy]
        assert structured_managed.read(ext,raw)==(source,True)

class StructuredProfile(unittest.TestCase):
    def test_workbook_style_and_frozen_source(self):
        parts=formats.archive(formats.render(".xlsx",BOOK))
        styles=parts["xl/styles.xml"]
        self.assertIn(b'<sz val="12"/><color rgb="FF202020"/>',styles)
        self.assertIn(b'<fgColor rgb="FFEEEEEE"/>',styles)
        self.assertIn(b'fontId="1" fillId="2"',styles)
        self.assertIn(b'defaultRowHeight="19"',parts["xl/worksheets/sheet1.xml"])
        self.assertIn("xl/charts/chart1.xml",parts)
        frozen(".xlsx",BOOK)
    @unittest.skipUnless(importlib.util.find_spec("pptx"),"optional presentation dependency absent")
    def test_presentation_style_and_frozen_source(self):
        parts=formats.archive(formats.render(".pptx",DECK))
        slide=parts["ppt/slides/slide1.xml"]
        self.assertIn(b'val="FFFFFF"',slide)
        self.assertIn(b'val="202020"',slide)
        self.assertIn(b'val="155000"',slide)
        frozen(".pptx",DECK)
        for name,data in parts.items():
            if name.endswith(".rels"):
                self.assertFalse(any(n.get("TargetMode")=="External" for n in formats.xml(data)))

if __name__=="__main__": unittest.main()
