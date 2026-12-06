import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from ucli import files, system, text
from ucli.cli import main

class Tools(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.a=self.root/"a.txt"
        self.a.write_bytes(b"hello world\n")
    def test_stat(self):
        self.assertEqual(files.inspect(self.a)["kind"],"file")
    def test_hash(self):
        self.assertEqual(len(files.digest(self.a)["sha256"]),64)
    def test_find(self):
        self.assertEqual(files.find(self.root,"*.txt"),[str(self.a)])
    def test_usage(self):
        self.assertEqual(files.usage(self.root)["logical_bytes"],12)
    def test_crlf_storage_and_copy(self):
        self.a.write_bytes(b"a\r\nb\r\n")
        self.assertEqual(files.usage(self.root)["logical_bytes"],6)
        b=self.root/"b"; files.copy(self.a,b,True)
        self.assertEqual(b.read_bytes(),b"a\r\nb\r\n")
    def test_duplicates(self):
        b=self.root/"b"; b.write_bytes(self.a.read_bytes())
        self.assertEqual(len(files.duplicates(self.root)),1)
    def test_compare(self):
        self.assertTrue(files.compare(self.a,self.a)["identical"])
        b=self.root/"b"; b.write_text("different")
        self.assertFalse(files.compare(self.a,b)["identical"])
    def test_copy_preview(self):
        b=self.root/"b"
        self.assertEqual(files.copy(self.a,b)["status"],"preview")
        self.assertFalse(b.exists())
    def test_copy_apply(self):
        b=self.root/"b"; files.copy(self.a,b,True)
        self.assertEqual(b.read_bytes(),self.a.read_bytes())
    def test_copy_collision(self):
        with self.assertRaises(FileExistsError): files.copy(self.a,self.a,True)
        self.assertEqual(self.a.read_text(),"hello world\n")
    def test_symlink(self):
        b=self.root/"link"
        try: b.symlink_to(self.a)
        except (OSError,NotImplementedError): self.skipTest("symlink unavailable")
        with self.assertRaises(ValueError): files.digest(b)
        self.assertNotIn(str(b),files.find(self.root,"*"))
    def test_info(self):
        self.assertIn("os",system.info())
    def test_disk(self):
        self.assertGreater(system.disk(self.root)["total_bytes"],0)
    def test_packages(self):
        self.assertFalse(system.packages()["executed"])
    def test_ip(self):
        self.assertTrue(system.ip("127.0.0.1")["loopback"])
        with self.assertRaises(ValueError): system.ip("invalid")
    def test_text_count(self):
        self.assertEqual(text.count(self.a)["words"],2)
    def test_json(self):
        self.a.write_text('{"a":1}')
        self.assertTrue(text.json_check(self.a)["valid"])
        self.assertEqual(text.json_format(self.a),{"a":1})
        self.a.write_text("NaN")
        with self.assertRaises(ValueError): text.json_check(self.a)
    def test_cli(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out): rc=main(["file","hash",str(self.a)])
        self.assertEqual(rc,0)
        self.assertIn("sha256",json.loads(out.getvalue()))
    def test_cli_failure(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["network","ip","bad"]),1)
    def test_memory(self):
        import platform
        if platform.system()!="Linux": self.skipTest("Linux only")
        self.assertGreater(system.memory()["MemTotal_bytes"],0)
