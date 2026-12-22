import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import safeexec, safeexec_apply
from ucli.cli import main


@unittest.skipUnless(sys.platform == "linux", "Linux private workspace")
class ReviewedCopyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src, self.dst = self.root/"source", self.root/"destination"
        self.src.write_bytes(b"fixture")
        self.sha = safeexec.copy_plan(self.src,self.dst)["plan_sha256"]

    def apply(self, **kwargs):
        return safeexec_apply.copy_reviewed(self.src,self.dst,self.sha,apply=True,**kwargs)

    def test_preview_and_apply(self):
        r=safeexec_apply.copy_reviewed(self.src,self.dst,self.sha)
        self.assertTrue(r["ok"])
        self.assertFalse(r["published"])
        self.assertFalse(self.dst.exists())
        r=self.apply()
        self.assertTrue(r["ok"])
        self.assertTrue(r["published"])
        self.assertTrue(r["durability_confirmed"])
        self.assertTrue(r["destination_readback_confirmed"])
        self.assertEqual(self.dst.read_bytes(),self.src.read_bytes())
        self.assertEqual(stat.S_IMODE(self.dst.stat().st_mode),0o600)
        self.assertEqual(sorted(p.name for p in self.root.iterdir()),["destination","source"])
        self.assertFalse(self.apply()["ok"])

    def test_changed_source_refused(self):
        self.src.write_bytes(b"changed")
        self.assertFalse(self.apply()["ok"])
        self.assertFalse(self.dst.exists())

    def test_collision_and_private_mode(self):
        self.dst.write_bytes(b"preserve")
        self.assertFalse(self.apply()["ok"])
        self.assertEqual(self.dst.read_bytes(),b"preserve")
        self.dst.unlink()
        self.root.chmod(0o755)
        self.assertFalse(self.apply()["ok"])
        self.assertFalse(self.dst.exists())

    def test_cross_workspace_refused(self):
        other=self.root/"other"
        other.mkdir()
        with self.assertRaises(ValueError):
            safeexec_apply.copy_reviewed(self.src,other/"target",self.sha,apply=True)

    def test_publication_race_no_clobber(self):
        original=os.link
        def collision(*args,**kwargs):
            self.dst.write_bytes(b"preserve")
            return original(*args,**kwargs)
        with patch("ucli.safeexec_apply.os.link",side_effect=collision):
            r=self.apply()
        self.assertFalse(r["ok"])
        self.assertFalse(r["published"])
        self.assertTrue(r["staging_cleanup_confirmed"])
        self.assertEqual(self.dst.read_bytes(),b"preserve")

    def test_staged_content_corruption_refused(self):
        original=os.write
        def corrupt(fd, data):
            return original(fd, b"x"*len(data))
        with patch("ucli.safeexec_apply.os.write",side_effect=corrupt):
            r=self.apply()
        self.assertFalse(r["ok"])
        self.assertFalse(self.dst.exists())
        self.assertTrue(r["staging_cleanup_confirmed"])

    def test_late_unrelated_stage_preserved_and_refuses(self):
        original = os.fsync
        other = self.root / (".ucli-stage-" + "a"*32)
        def inject(fd):
            original(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                other.write_bytes(b"unrelated")
                other.chmod(0o600)
        with patch("ucli.safeexec_apply.os.fsync", side_effect=inject):
            r = self.apply()
        self.assertFalse(r["ok"])
        self.assertFalse(r["published"])
        self.assertFalse(self.dst.exists())
        self.assertEqual(other.read_bytes(), b"unrelated")
        self.assertEqual(sorted(x.name for x in self.root.iterdir()), [other.name, "source"])

    def test_stage_error_never_publishes(self):
        with patch("ucli.safeexec_apply.os.write",side_effect=OSError("fixture")):
            r=self.apply()
        self.assertFalse(r["ok"])
        self.assertFalse(self.dst.exists())
        self.assertTrue(r["staging_cleanup_confirmed"])
        self.assertEqual([p.name for p in self.root.iterdir()],["source"])

    def test_directory_fsync_failure_does_not_delete_destination(self):
        original=os.fsync
        def fail(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError("fixture")
            return original(fd)
        with patch("ucli.safeexec_apply.os.fsync",side_effect=fail):
            r=self.apply()
        self.assertFalse(r["ok"])
        self.assertTrue(r["published"])
        self.assertFalse(r["durability_confirmed"])
        self.assertEqual(self.dst.read_bytes(),b"fixture")

    def test_published_name_replaced_refuses_without_cleanup(self):
        original = os.link
        def replace(*args, **kwargs):
            original(*args, **kwargs)
            self.dst.unlink()
            self.dst.write_bytes(b"preserve replacement")
        with patch("ucli.safeexec_apply.os.link", side_effect=replace):
            r = self.apply()
        self.assertFalse(r["ok"])
        self.assertTrue(r["published"])
        self.assertEqual(r["status"], "published-unconfirmed")
        self.assertFalse(r["destination_readback_confirmed"])
        self.assertEqual(self.dst.read_bytes(), b"preserve replacement")

    def test_source_changes_after_publication_refuses_witness(self):
        original = os.fsync
        def change(fd):
            original(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                self.src.write_bytes(b"changed")
        with patch("ucli.safeexec_apply.os.fsync", side_effect=change):
            r = self.apply()
        self.assertFalse(r["ok"])
        self.assertTrue(r["published"])
        self.assertNotIn("continuity_witness_sha256", r)
        self.assertEqual(self.dst.read_bytes(), b"fixture")

    def test_same_size_rewrite_with_unchanged_fingerprint_refuses_witness(self):
        from ucli import safeexec_apply
        original_fsync = os.fsync
        original_fingerprint = safeexec_apply._fingerprint
        source_before = self.src.stat()
        frozen = original_fingerprint(source_before)
        def fingerprint(info):
            if os.path.samestat(info, source_before):
                return frozen
            return original_fingerprint(info)
        def change(fd):
            original_fsync(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                self.src.write_bytes(b"changed")
        with patch("ucli.safeexec_apply._fingerprint", side_effect=fingerprint), patch("ucli.safeexec_apply.os.fsync", side_effect=change):
            r = self.apply()
        self.assertFalse(r["ok"])
        self.assertTrue(r["published"])
        self.assertEqual(r["status"], "published-unconfirmed")
        self.assertNotIn("continuity_witness_sha256", r)
        self.assertEqual(self.dst.read_bytes(), b"fixture")
        self.assertEqual(self.src.read_bytes(), b"changed")

    def test_published_content_changed_refuses_without_cleanup(self):
        original = os.fsync
        def change(fd):
            original(fd)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                self.dst.write_bytes(b"changed")
        with patch("ucli.safeexec_apply.os.fsync", side_effect=change):
            r = self.apply()
        self.assertFalse(r["ok"])
        self.assertTrue(r["published"])
        self.assertFalse(r["destination_readback_confirmed"])
        self.assertEqual(self.dst.read_bytes(), b"changed")

    def test_cli_preview_and_explicit_apply(self):
        for flags in ([],["--apply"]):
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["file","copy-reviewed",str(self.src),str(self.dst),self.sha]+flags),0)
            self.assertEqual(json.loads(out.getvalue())["published"],bool(flags))

class PlatformRefusal(unittest.TestCase):
    def test_unsupported_before_path_access(self):
        with patch("ucli.safeexec_apply.sys.platform","win32"),patch("ucli.safeexec_apply.safeexec.copy_plan",side_effect=AssertionError("read")):
            with self.assertRaisesRegex(ValueError,"Linux only"):
                safeexec_apply.copy_reviewed("source","destination","0"*64,apply=True)
