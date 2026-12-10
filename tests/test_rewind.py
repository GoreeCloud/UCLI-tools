import contextlib
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import manifest, rewind
from ucli.cli import main


class RewindTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "tree"
        self.root.mkdir()
        self.saved = self.root.parent / "reviewed.json"
        (self.root / "private-a").write_bytes(b"first")
        (self.root / "private-b").write_bytes(b"second")

    def put(self, obj=None):
        return self.raw(json.dumps(manifest.snapshot(self.root) if obj is None else obj).encode())

    def raw(self, raw):
        self.saved.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_match_and_redacted_counts(self):
        sha = self.put()
        r = rewind.review(self.root, self.saved, sha.upper())
        self.assertTrue(r["ok"])
        self.assertEqual(r["expected_files"], 2)
        self.assertEqual(r["observed_bytes"], 11)
        self.assertEqual(r["status"], "content-match")
        for key in ("restore_tested","metadata_verified","provenance_verified","atomic_snapshot","restore_authorized","restore_performed"):
            self.assertFalse(r[key])
        self.assertNotIn("private-a", json.dumps(r))
        self.assertNotIn(str(self.root), json.dumps(r))

    def test_drift(self):
        sha = self.put()
        (self.root / "private-a").write_bytes(b"other")
        (self.root / "private-b").unlink()
        (self.root / "private-c").write_bytes(b"third")
        r = rewind.review(self.root, self.saved, sha)
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"], "mismatch")
        self.assertEqual((r["missing_count"],r["added_count"],r["changed_count"]),(1,1,1))
        self.assertEqual((self.root / "private-a").read_bytes(), b"other")

    def test_empty_does_not_imply_recoverable(self):
        for p in self.root.iterdir():p.unlink()
        r=rewind.review(self.root,self.saved,self.put())
        self.assertTrue(r["content_matches"])
        self.assertFalse(r["ok"])
        self.assertEqual(r["status"],"empty-manifest")

    def test_digest_and_schema_before_scan(self):
        sha=self.put()
        with patch("ucli.rewind.manifest.snapshot",side_effect=AssertionError("scan")):
            with self.assertRaisesRegex(ValueError,"digest mismatch"):
                rewind.review(self.root,self.saved,"0"*64)
            with self.assertRaises(ValueError):
                rewind.review(self.root,self.saved,"bad")
            for raw in (b'{"schema_version":1,"schema_version":1}',b"{}",b"[]"):
                with self.assertRaisesRegex(ValueError,"invalid recovery manifest"):
                    rewind.review(self.root,self.saved,self.raw(raw))

    def test_untrusted_names_never_scanned(self):
        obj=manifest.snapshot(self.root)
        obj["files"][0]["path"]="../secret"
        sha=self.put(obj)
        with patch("ucli.rewind.manifest.snapshot",side_effect=AssertionError("scan")):
            with self.assertRaisesRegex(ValueError,"invalid recovery manifest"):
                rewind.review(self.root,self.saved,sha)

    def test_bound_and_reparse(self):
        from types import SimpleNamespace
        sha=self.put()
        with patch("ucli.rewind.manifest.MAX",2):
            with self.assertRaisesRegex(ValueError,"oversized"):
                rewind.review(self.root,self.saved,sha)
        with patch("ucli.rewind.regular",return_value=(self.saved,SimpleNamespace(st_size=5,st_file_attributes=0x400))),patch("ucli.rewind.open_regular",side_effect=AssertionError("open")):
            with self.assertRaises(ValueError):rewind.review(self.root,self.saved,sha)

    def test_cli_exit_and_inert_behavior(self):
        sha=self.put()
        for changed in (False,True):
            if changed:(self.root/"private-a").write_bytes(b"other")
            out=io.StringIO()
            with patch("ucli.cli.dispatch",side_effect=AssertionError("dispatch")),patch("subprocess.run",side_effect=AssertionError("process")),patch("socket.socket",side_effect=AssertionError("network")),contextlib.redirect_stdout(out):
                self.assertEqual(main(["recovery","review",str(self.root),str(self.saved),sha]),int(changed))
            self.assertEqual(json.loads(out.getvalue())["ok"],not changed)

    def test_unsafe_tree_refusal(self):
        sha=self.put()
        link=self.root/"link"
        try:link.symlink_to(self.root/"private-a")
        except (OSError,NotImplementedError):self.skipTest("symlink unavailable")
        with self.assertRaisesRegex(ValueError,"tree unavailable"):
            rewind.review(self.root,self.saved,sha)

    def test_impossible_file_ancestor_refused_before_scan(self):
        obj = manifest.snapshot(self.root)
        obj["files"].append({"path": "private-a/child", "bytes": 0,
                             "sha256": hashlib.sha256(b"").hexdigest()})
        sha = self.put(obj)
        with patch("ucli.rewind.manifest.snapshot", side_effect=AssertionError("scan")):
            with self.assertRaisesRegex(ValueError, "invalid recovery manifest"):
                rewind.review(self.root, self.saved, sha)

    def test_lexically_similar_siblings_are_valid(self):
        obj = manifest.snapshot(self.root)
        obj["files"].append({"path": "private-a-other/child", "bytes": 0,
                             "sha256": hashlib.sha256(b"").hexdigest()})
        self.assertEqual(len(manifest.entries(obj)), 3)
