import importlib.util
import os
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from documentor import history,history_rekey
from documentor.formats import DocumentError
from documentor.workspace import Workspace

@unittest.skipUnless(importlib.util.find_spec("cryptography"),"optional cryptography unavailable")
class RekeyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.base=Path(self.temp.name)
        self.src=self.base/"source";self.dst=self.base/"destination"
        self.src.mkdir(mode=0o700);self.dst.mkdir(mode=0o700)
        self.old=os.urandom(32);self.new=os.urandom(32)
        self.ws=Workspace(self.src,history_key=self.old)
        self.other=Workspace(self.dst)
        self.r=self.ws.create("a.md","Original")["revision"]
        self.current=self.ws.replace("a.md",self.r,"Original","Changed")["revision"]
        self.ws.create("b.md","Second")
        r=self.ws.read("b.md")["revision"]
        self.ws.replace("b.md",r,"Second","Updated")
    def tearDown(self):
        self.ws.close();self.other.close();self.temp.cleanup()
    def contents(self,base):
        return {p.name:p.read_bytes() for p in (base/history.ENCRYPTED_DIRECTORY).iterdir()}
    def test_preview_copy_and_restore(self):
        before=self.contents(self.src)
        preview=history_rekey.rekey(self.ws,self.other,self.new)
        self.assertEqual(preview["entries"],2)
        self.assertFalse(preview["published"])
        self.assertFalse(list(self.dst.iterdir()))
        result=history_rekey.rekey(self.ws,self.other,self.new,True)
        self.assertTrue(result["published"])
        self.assertEqual(self.contents(self.src),before)
        self.assertEqual(set(self.contents(self.dst)),set(before))
        self.assertNotEqual(self.contents(self.dst),before)
        # Destination remains history-only; owner may copy a separately verified live file.
        ws=Workspace(self.dst,history_key=self.new)
        try:
            self.assertEqual(ws.create("a.md","Changed")["revision"],self.current)
            ws.restore("a.md",self.current,self.r)
            self.assertEqual(ws.read("a.md")["text"],"Original")
        finally: ws.close()
        wrong=Workspace(self.dst,history_key=self.old)
        try:
            with self.assertRaises(DocumentError): wrong.revisions("a.md")
        finally: wrong.close()
        with self.assertRaises(DocumentError): history_rekey.rekey(self.ws,self.other,self.new,True)
    def test_same_key_and_wrong_key_and_interruption(self):
        with self.assertRaises(DocumentError):
            history_rekey.rekey(self.ws,self.other,self.old,True)
        wrong=Workspace(self.src,history_key=os.urandom(32))
        try:
            with self.assertRaises(DocumentError): history_rekey.rekey(wrong,self.other,self.new,True)
        finally: wrong.close()
        original=self.contents(self.src)
        with patch("documentor.history_rekey.publish",side_effect=OSError("simulated failure")):
            with self.assertRaises(OSError): history_rekey.rekey(self.ws,self.other,self.new,True)
        self.assertEqual(self.contents(self.src),original)
        self.assertFalse(list(self.dst.iterdir()))
    def test_cli_rekey_and_corruption(self):
        old=self.base/"old.key";new=self.base/"new.key"
        for file,key in ((old,self.old),(new,self.new)):
            file.write_bytes(key);file.chmod(0o600)
        cmd=[sys.executable,"-m","documentor","--root",str(self.src),"--history-key-file",str(old),"history-rekey","--destination",str(self.dst),"--new-key-file",str(new)]
        preview=subprocess.run(cmd,capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(preview.stdout)["entries"],2)
        name=next(iter(self.contents(self.src)))
        file=self.src/history.ENCRYPTED_DIRECTORY/name
        original=file.read_bytes();file.write_bytes(original[:-1]+bytes([original[-1]^1]))
        denied=subprocess.run(cmd+["--apply"],capture_output=True,text=True)
        self.assertNotEqual(denied.returncode,0)
        self.assertFalse(list(self.dst.iterdir()))
        file.write_bytes(original)
        result=subprocess.run(cmd+["--apply"],capture_output=True,text=True,check=True)
        self.assertTrue(json.loads(result.stdout)["published"])

    def test_nonempty_destination_and_same_workspace(self):
        (self.dst/"keep.txt").write_text("Keep")
        with self.assertRaises(DocumentError): history_rekey.rekey(self.ws,self.other,self.new,True)
        self.assertEqual((self.dst/"keep.txt").read_text(),"Keep")
        with self.assertRaises(DocumentError): history_rekey.rekey(self.ws,self.ws,self.new,True)
if __name__=="__main__": unittest.main()
