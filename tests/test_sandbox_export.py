import contextlib
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox, sandbox_export
from ucli.cli import main

@unittest.skipUnless(sys.platform=="linux" and getattr(os,"geteuid",lambda:0)()!=0,
                     "non-root Linux private export")
class ExportTests(unittest.TestCase):
    def setUp(self):
        a=tempfile.TemporaryDirectory(dir="/tmp")
        b=tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(a.cleanup)
        self.addCleanup(b.cleanup)
        self.root=Path(a.name)
        self.dest=Path(b.name)
        self.file=self.root/"fixture.bin"
        self.data=b"\x00\xffsynthetic\r\n"
        self.file.write_bytes(self.data)
        self.file.chmod(0o600)
        self.target=self.dest/"result.bin"

    def export(self, command=("cat","fixture.bin"),apply=False):
        return sandbox.export(str(self.root),str(self.target),list(command),apply=apply)

    def test_preview_no_execution_or_write(self):
        with patch.object(sandbox,"_workspace") as execute, patch.object(sandbox_export,"publish") as publish:
            self.assertFalse(self.export()["created"])
            execute.assert_not_called()
            publish.assert_not_called()
        self.assertEqual(list(self.dest.iterdir()),[])

    def test_destination_denial(self):
        for path in (self.root/"result.bin", self.dest/"x.sh", self.dest/"hidden/.file.bin"):
            with patch.object(sandbox,"_workspace") as execute:
                with self.assertRaises(ValueError):
                    sandbox.export(str(self.root),str(path),["true"],apply=True)
                execute.assert_not_called()
        self.target.symlink_to(self.file)
        with self.assertRaises(ValueError):
            self.export(apply=True)
        self.assertEqual(self.file.read_bytes(),self.data)

    def test_public_destination_rejected(self):
        self.dest.chmod(0o755)
        with self.assertRaises(ValueError):
            self.export()

    def test_existing_and_late_collision(self):
        self.target.write_bytes(b"existing")
        with patch.object(sandbox,"_workspace") as execute:
            with self.assertRaises(ValueError):
                self.export(apply=True)
            execute.assert_not_called()
        self.assertEqual(self.target.read_bytes(),b"existing")
        self.target.unlink()
        with sandbox_export.destination(str(self.root),str(self.target)) as (fd,name):
            self.target.write_bytes(b"late")
            with self.assertRaises(ValueError):
                sandbox_export.publish(fd,name,self.data)
        self.assertEqual(self.target.read_bytes(),b"late")
        self.assertEqual(list(self.dest.iterdir()),[self.target])

    def test_failure_empty_and_limit_no_publication(self):
        for result in ({"ok":False,"stdout":self.data},{"ok":True,"stdout":b""}):
            with patch.object(sandbox,"_workspace",return_value=result):
                self.assertFalse(self.export(apply=True)["ok"])
            self.assertFalse(self.target.exists())
        with sandbox_export.destination(str(self.root),str(self.target)) as (fd,name):
            with self.assertRaises(ValueError):
                sandbox_export.publish(fd,name,b"x"*65536)
        self.assertEqual(list(self.dest.iterdir()),[])

    def test_live_exact_bytes_and_private_mode(self):
        if not sandbox.status()["available"]:
            self.skipTest("isolation unavailable")
        result=self.export(apply=True)
        self.assertTrue(result["ok"],result)
        self.assertTrue(result["created"])
        self.assertEqual(result["sha256"],hashlib.sha256(self.data).hexdigest())
        self.assertEqual(self.target.read_bytes(),self.data)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode),0o600)
        self.assertEqual(self.file.read_bytes(),self.data)
        self.assertNotIn("stdout",result)
        self.assertEqual(list(self.dest.iterdir()),[self.target])

    def test_live_failure_and_output_cap_no_file(self):
        if not sandbox.status()["available"]:
            self.skipTest("isolation unavailable")
        for command in (["false"],["true"],["python3","-I","-B","-c","import os;os.write(1,b'x'*65536)"]):
            self.assertFalse(self.export(command,apply=True)["ok"])
            self.assertEqual(list(self.dest.iterdir()),[])

    def test_cli_explicit_apply_and_preview(self):
        args=["sandbox","export",str(self.root),str(self.target),"--","cat","fixture.bin"]
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(args),0)
        self.assertFalse(json.loads(out.getvalue())["created"])
        if not sandbox.status()["available"]:
            self.skipTest("isolation unavailable")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(args[:2]+["--apply"]+args[2:]),0)
        self.assertTrue(json.loads(out.getvalue())["created"])
        self.assertEqual(self.target.read_bytes(),self.data)
