import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import safeexec
from ucli.cli import main


class SafeExecTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src = self.root / "source"
        self.src.write_bytes(b"fixture")
        self.dst = self.root / "destination"

    def plan(self):
        return safeexec.copy_plan(self.src, self.dst)

    def test_stable_plan_and_no_mutation(self):
        first = self.plan()
        self.assertEqual(first, self.plan())
        self.assertEqual(len(first["plan_sha256"]), 64)
        self.assertFalse(first["plan"]["execution_authorized"])
        self.assertFalse(first["plan"]["apply_supported"])
        self.assertFalse(first["plan"]["atomic_snapshot"])
        self.assertFalse(self.dst.exists())
        r = safeexec.recheck_copy(self.src, self.dst, first["plan_sha256"].upper())
        self.assertTrue(r["ok"])
        self.assertFalse(r["execution_authorized"])
        self.assertFalse(self.dst.exists())

    def test_changed_bytes_same_size_and_different_destination(self):
        first = self.plan()["plan_sha256"]
        self.assertFalse(safeexec.recheck_copy(self.src, self.root / "different", first)["ok"])
        self.src.write_bytes(b"changed")
        self.assertFalse(safeexec.recheck_copy(self.src, self.dst, first)["ok"])

    def test_collision_and_missing_source(self):
        first = self.plan()["plan_sha256"]
        self.dst.write_bytes(b"preserve")
        with self.assertRaises(ValueError):
            self.plan()
        self.assertFalse(safeexec.recheck_copy(self.src, self.dst, first)["ok"])
        self.assertEqual(self.dst.read_bytes(), b"preserve")
        self.src.unlink()
        self.assertFalse(safeexec.recheck_copy(self.src, self.dst, first)["ok"])

    def test_ancestor_link_and_dangling_destination(self):
        real = self.root / "real"
        real.mkdir()
        link = self.root / "link"
        try:
            link.symlink_to(real, target_is_directory=True)
            self.dst.symlink_to(self.root / "absent")
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError):
            safeexec.copy_plan(self.src, link / "target")
        with self.assertRaises(ValueError):
            self.plan()

    def test_invalid_digest_before_read(self):
        with patch("ucli.safeexec.copy_plan", side_effect=AssertionError("must not read")):
            for bad in ("x"*64, "0"*63, "0"*64+"\n"):
                with self.assertRaises(ValueError):
                    safeexec.recheck_copy(self.src, self.dst, bad)

    def test_source_change_during_hash(self):
        original = safeexec.files.digest
        def mutate(path):
            r = original(path)
            self.src.write_bytes(b"changed source")
            return r
        with patch("ucli.safeexec.files.digest", side_effect=mutate):
            with self.assertRaisesRegex(ValueError, "source changed"):
                self.plan()

    def test_cli_exit_and_no_apply(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["file","copy-plan",str(self.src),str(self.dst)]), 0)
        digest = json.loads(out.getvalue())["plan_sha256"]
        for expected, code in ((digest, 0), ("0"*64, 1)):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["file","copy-recheck",str(self.src),str(self.dst),expected]), code)
            self.assertEqual(json.loads(out.getvalue())["ok"], code == 0)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["file","copy-plan",str(self.src),str(self.dst),"--apply"])
        self.assertFalse(self.dst.exists())
