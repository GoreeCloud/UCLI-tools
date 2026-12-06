"""Focused source-layout admission tests; no builds or real data."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import package as pkg

REF = "1" * 40

def tree(*paths, mode="100644", kind="blob"):
    return b"".join((mode+" "+kind+" "+"2"*40+"\t"+path+"\0").encode() for path in paths)

class LayoutTests(unittest.TestCase):
    def layout(self, raw):
        with patch.object(pkg, "command", side_effect=[(REF+"\n").encode(),raw]):
            return pkg.source_layout(REF)

    def test_standalone(self):
        self.assertEqual(self.layout(tree("main.go","go.mod")),Path("."))

    def test_module(self):
        self.assertEqual(self.layout(tree("tools/adm/main.go","tools/adm/go.mod")),Path("tools/adm"))

    def test_missing_partial_ambiguous_and_unknown(self):
        for raw in (b"",tree("main.go"),tree("go.mod","tools/adm/main.go","tools/adm/go.mod"),
                    tree("main.go","go.mod","tools/adm/main.go","tools/adm/go.mod"),
                    tree("elsewhere/main.go","elsewhere/go.mod"),tree("main.go","main.go","go.mod")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                self.layout(raw)

    def test_reject_symlink_and_nonblob(self):
        for mode,kind in (("120000","blob"),("160000","commit"),("040000","tree")):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.layout(tree("main.go","go.mod",mode=mode,kind=kind))

    def test_bad_ref_never_calls_git(self):
        with patch.object(pkg,"command") as run:
            for ref in ("main","1"*39,"g"*40,"--help"):
                with self.assertRaises(ValueError):
                    pkg.source_layout(ref)
            run.assert_not_called()

    def test_ref_must_resolve_exact_commit(self):
        with patch.object(pkg,"command",return_value=b"2"*40+b"\n"):
            with self.assertRaises(ValueError):
                pkg.source_layout(REF)

    def test_archive_scope(self):
        for layout,args in ((Path("."),()),(Path("tools/adm"),("--","tools/adm"))):
            with patch.object(pkg,"source_layout",return_value=layout), patch.object(pkg,"command",return_value=b"archive") as run:
                self.assertEqual(pkg.source_archive(REF),(layout,b"archive"))
                run.assert_called_once_with("git","archive","--format=tar",REF,*args)

if __name__ == "__main__":
    unittest.main()
