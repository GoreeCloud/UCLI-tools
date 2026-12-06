import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import sandbox
from ucli.cli import main

class PythonProfileDispatchTests(unittest.TestCase):
    def test_fixed_runner(self):
        with patch.object(sandbox,"workspace",return_value={"ok":True}) as run:
            result = sandbox.python_check("private")
            self.assertEqual(result["development_profile"],"python-syntax-v1")
            run.assert_called_once_with("private",["python3","-I","-B","-S","-c",sandbox._PYTHON_CHECK])
        with patch.object(sandbox,"workspace",return_value={"ok":True}) as run:
            result = sandbox.python_test("private")
            self.assertEqual(result["development_profile"],"python-unittest-v1")
            run.assert_called_once_with("private",["python3","-I","-B","-S","-c",sandbox._PYTHON_TEST])

    def test_cli_non_success_exit(self):
        with patch.object(sandbox,"workspace",return_value={"ok":False}), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["sandbox","python-check","private"]),1)
            self.assertEqual(main(["sandbox","python-test","private"]),1)

@unittest.skipUnless(sys.platform=="linux","Linux sandbox only")
class PythonProfileLiveTests(unittest.TestCase):
    def setUp(self):
        if not sandbox.status()["available"]:
            self.skipTest("system isolation unavailable")
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self,name,data):
        p = self.root/name
        p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        p.write_text(data)
        p.chmod(0o600)
        return p

    def test_syntax_no_import_and_failure(self):
        p = self.write("module.py","raise RuntimeError('must not run')\n")
        result = sandbox.python_check(str(self.root))
        self.assertTrue(result["ok"],result)
        self.assertEqual(result["stdout"],"Python syntax checked: 1 files\n")
        self.assertEqual(p.read_text(),"raise RuntimeError('must not run')\n")
        self.write("broken.py","def broken(:\n")
        result = sandbox.python_check(str(self.root))
        self.assertFalse(result["ok"],result)
        self.assertIn("SyntaxError",result["stderr"])

    def test_empty_source_denied(self):
        result = sandbox.python_check(str(self.root))
        self.assertFalse(result["ok"],result)

    def test_live_pass_and_failure(self):
        self.write("sample.py","def answer(): return 42\n")
        test = self.write("tests/test_sample.py",
           "import unittest,os,socket\nfrom sample import answer\n"
           "class Test(unittest.TestCase):\n"
           " def test_answer(self):\n"
           "  self.assertEqual(answer(),42)\n"
           "  self.assertEqual(os.getcwd(),'/workspace')\n"
           "  self.assertEqual({n for _,n in socket.if_nameindex()},{'lo'})\n"
           "  self.assertTrue(os.statvfs('/workspace').f_flag & os.ST_RDONLY)\n"
           "  self.assertFalse(os.path.exists('/home'))\n")
        before = test.read_bytes()
        result = sandbox.python_test(str(self.root))
        self.assertTrue(result["ok"],result)
        self.assertIn("Ran 1 test",result["stderr"])
        self.assertEqual(test.read_bytes(),before)
        self.assertFalse(any(self.root.rglob("__pycache__")))
        self.write("tests/test_sample.py","import unittest\nclass Test(unittest.TestCase):\n def test_fail(self): self.fail('synthetic')\n")
        self.assertFalse(sandbox.python_test(str(self.root))["ok"])

    def test_no_test_and_all_skipped_fail(self):
        self.write("tests/test_empty.py","pass\n")
        result = sandbox.python_test(str(self.root))
        self.assertFalse(result["ok"],result)
        self.assertIn("no unit tests discovered",result["stderr"])
        self.write("tests/test_empty.py","import unittest\nclass Test(unittest.TestCase):\n @unittest.skip('synthetic')\n def test_skip(self): pass\n")
        self.assertFalse(sandbox.python_test(str(self.root))["ok"])
