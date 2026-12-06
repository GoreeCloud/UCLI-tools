import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox, sandbox_workspace as ws
from ucli.cli import main

@unittest.skipUnless(sys.platform=="linux" and getattr(os,"geteuid",lambda:0)()!=0,
                     "owner-local non-root Linux snapshot only")
class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root/"example.txt"
        self.file.write_bytes(b"synthetic\n")
        self.file.chmod(0o600)

    def test_snapshot_independent_and_cleaned(self):
        with ws.snapshot(str(self.root)) as (path, counts):
            self.assertEqual(counts,{"entries":1,"files":1,"bytes":10})
            self.assertEqual((Path(path)/"example.txt").read_bytes(),b"synthetic\n")
            self.file.write_bytes(b"new content")
            self.assertEqual((Path(path)/"example.txt").read_bytes(),b"synthetic\n")
        self.assertFalse(Path(path).parent.exists())

    def test_deny_symlink_root_and_entries(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as other:
            alias = Path(other)/"alias"
            alias.symlink_to(self.root,target_is_directory=True)
            with self.assertRaises(ValueError), ws.snapshot(str(alias)):
                pass
        (self.root/"link").symlink_to(self.file)
        with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
            pass

    def test_deny_hardlinks(self):
        os.link(self.file,self.root/"hardlink")
        with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
            pass

    def test_deny_special_file(self):
        os.mkfifo(self.root/"fifo",0o600)
        with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
            pass

    def test_deny_hidden_entries_and_public_root(self):
        (self.root/".env").write_text("synthetic")
        with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
            pass
        (self.root/".env").unlink()
        self.root.chmod(0o755)
        with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
            pass

    def test_bounded_entries_and_bytes(self):
        with patch.object(ws,"MAX_BYTES",5):
            with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
                pass
        with patch.object(ws,"MAX_ENTRIES",0):
            with self.assertRaises(ValueError), ws.snapshot(str(self.root)):
                pass

    def test_unsafe_roots_denied(self):
        for root in ("/",str(Path.home()),".",str(self.root)+"/.."):
            with self.assertRaises(ValueError), ws.snapshot(root):
                pass

    def test_no_snapshot_without_isolation(self):
        with patch.object(sandbox,"status",return_value={"available":False}), patch.object(ws,"snapshot") as copy:
            with self.assertRaises(ValueError):
                sandbox.workspace(str(self.root),["true"])
            copy.assert_not_called()

    def test_live_read_only_and_no_export(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        before = self.file.read_bytes()
        result = sandbox.workspace(str(self.root),["cat","example.txt"])
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["stdout"],"synthetic\n")
        self.assertEqual(result["workspace"]["mode"],"read-only-copy")
        result = sandbox.workspace(str(self.root),["python3","-I","-B","-c",
              "import os,errno; assert os.getcwd()=='/workspace'; "
              "assert os.statvfs('/workspace').f_flag & os.ST_RDONLY; "
              "assert not os.path.exists('/home'); "
              "open('/tmp/transient','x').close(); "
              "open('example.txt','w').close()"])
        self.assertFalse(result["ok"],result)
        self.assertIn("Read-only file system",result["stderr"])
        self.assertEqual(self.file.read_bytes(),before)
        self.assertEqual(list(self.root.iterdir()),[self.file])

    def test_internal_mount_path_not_user_controlled(self):
        with self.assertRaises(ValueError):
            sandbox._argv(["true"],str(self.root))
