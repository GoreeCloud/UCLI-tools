import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ucli import manifest, registry
from ucli.cli import main

class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/"tree"
        self.root.mkdir()
        self.saved = Path(self.tmp.name)/"manifest.json"
        (self.root/"nested").mkdir()
        (self.root/"nested"/"b.txt").write_bytes(b"second")
        (self.root/"a.txt").write_bytes(b"first")

    def save(self,obj=None):
        self.saved.write_text(json.dumps(manifest.snapshot(self.root) if obj is None else obj),encoding="utf-8")

    def test_deterministic_and_relative(self):
        obj=manifest.snapshot(self.root)
        self.assertEqual(obj,manifest.snapshot(self.root))
        self.assertEqual([r["path"] for r in obj["files"]],["a.txt","nested/b.txt"])
        self.assertEqual(obj["files"][0]["sha256"],hashlib.sha256(b"first").hexdigest())
        self.assertNotIn(str(self.root),json.dumps(obj))

    def test_empty(self):
        p=Path(self.tmp.name)/"empty"
        p.mkdir()
        self.assertEqual(manifest.snapshot(p)["files"],[])

    def test_match_and_differences(self):
        self.save()
        self.assertTrue(manifest.verify(self.root,self.saved)["matches"])
        (self.root/"a.txt").write_bytes(b"other")
        (self.root/"nested"/"b.txt").unlink()
        (self.root/"c.txt").write_bytes(b"third")
        self.assertEqual(manifest.verify(self.root,self.saved),{"matches":False,"expected_files":2,"actual_files":2,"missing":["nested/b.txt"],"added":["c.txt"],"changed":["a.txt"]})

    def test_reject_untrusted_paths_and_schema(self):
        obj=manifest.snapshot(self.root)
        for value in ("../secret","/secret","C:/secret","nested/../secret","nested//b.txt","a\\b"):
            with self.subTest(value=value):
                bad=json.loads(json.dumps(obj));bad["files"][0]["path"]=value
                self.save(bad)
                with patch.object(manifest,"snapshot",side_effect=AssertionError("scan")):
                    with self.assertRaises(ValueError):manifest.verify(self.root,self.saved)
        for field,value in (("schema_version",True),("schema_version",2),("kind","other"),("files",{})):
            bad=dict(obj);bad[field]=value;self.save(bad)
            with self.assertRaises(ValueError):manifest.verify(self.root,self.saved)

    def test_duplicate_and_invalid_entries(self):
        obj=manifest.snapshot(self.root)
        for key,value in (("bytes",True),("bytes",-1),("sha256","bad")):
            bad=json.loads(json.dumps(obj));bad["files"][0][key]=value
            self.save(bad)
            with self.assertRaises(ValueError):manifest.verify(self.root,self.saved)
        obj["files"].append(obj["files"][0]);self.save(obj)
        with self.assertRaises(ValueError):manifest.verify(self.root,self.saved)
        self.saved.write_text('{"schema_version":1,"schema_version":1}',encoding="utf-8")
        with self.assertRaises(ValueError):manifest.verify(self.root,self.saved)

    def test_bounds(self):
        with patch.object(manifest,"LIMIT",1):
            with self.assertRaises(ValueError):manifest.snapshot(self.root)
        with patch.object(manifest,"BYTE_LIMIT",5):
            with self.assertRaises(ValueError):manifest.snapshot(self.root)
        with patch.object(manifest,"MAX",20):
            with self.assertRaises(ValueError):manifest.snapshot(self.root)

    def test_link_refusal(self):
        link=self.root/"link"
        try:link.symlink_to(self.root/"a.txt")
        except (OSError,NotImplementedError):self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError):manifest.snapshot(self.root)

    def test_directory_and_root_link_refusal(self):
        link=self.root/"dir-link"
        try:link.symlink_to(self.root/"nested",target_is_directory=True)
        except (OSError,NotImplementedError):self.skipTest("directory symlink unavailable")
        with self.assertRaises(ValueError):manifest.snapshot(self.root)
        root_link=Path(self.tmp.name)/"root-link"
        root_link.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(ValueError):manifest.snapshot(root_link)

    def test_mutation_detection(self):
        original=manifest.identity
        calls=0
        def changed(s):
            nonlocal calls
            calls+=1
            result=original(s)
            if calls==3:
                return (*result[:-1],result[-1]+1)
            return result
        with patch.object(manifest,"identity",side_effect=changed):
            with self.assertRaisesRegex(ValueError,"changed"):manifest.snapshot(self.root)

    def test_cli_status_and_registry(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["file","manifest",str(self.root)]),0)
        self.saved.write_text(out.getvalue(),encoding="utf-8")
        (self.root/"a.txt").write_bytes(b"modified")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["file","verify-manifest",str(self.root),str(self.saved)]),1)
        self.assertEqual(json.loads(out.getvalue())["changed"],["a.txt"])
        for name in ("ucli.file.manifest","ucli.file.verify-manifest"):
            row=registry.describe(name)["capabilities"][0]
            self.assertEqual(row["mesh"]["state"],"required-unqualified")
            self.assertFalse(row["remote_execution_allowed"])

if __name__ == "__main__":
    unittest.main()
