import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
import json
from pathlib import Path
from documentor import history, history_crypto
from documentor.formats import DocumentError
from documentor.workspace import Workspace

HAS_CRYPTO=importlib.util.find_spec("cryptography") is not None

class KeyTests(unittest.TestCase):
    def test_key_file_constraints(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d); root=base/"workspace"; root.mkdir()
            key=base/"key"; key.write_bytes(os.urandom(32)); key.chmod(0o600)
            self.assertEqual(history_crypto.load_key(str(key),str(root)),key.read_bytes())
            key.chmod(0o644)
            with self.assertRaises(DocumentError): history_crypto.load_key(str(key),str(root))
            key.chmod(0o600)
            link=base/"link"; link.symlink_to(key)
            with self.assertRaises(OSError): history_crypto.load_key(str(link),str(root))
            inside=root/"key"; inside.write_bytes(os.urandom(32)); inside.chmod(0o600)
            with self.assertRaises(DocumentError): history_crypto.load_key(str(inside),str(root))
            key.write_bytes(b"short")
            with self.assertRaises(DocumentError): history_crypto.load_key(str(key),str(root))
            with self.assertRaises(DocumentError): history_crypto.load_key("relative",str(root))

@unittest.skipUnless(HAS_CRYPTO,"optional cryptography dependency missing")
class EncryptedHistory(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)/"workspace"; self.root.mkdir(mode=0o700)
        self.key=os.urandom(32)
        self.ws=Workspace(self.root,history_key=self.key)
    def tearDown(self):
        self.ws.close()
        self.temp.cleanup()
    def change(self,path="a.md",managed=False):
        initial=self.ws.create(path,"# Private synthetic content\n**Old**",managed=managed)["revision"]
        original=(self.root/path).read_bytes()
        preview=self.ws.replace(path,initial,"Old","New",True)
        self.assertFalse((self.root/history.ENCRYPTED_DIRECTORY).exists())
        result=self.ws.replace(path,initial,"Old","New")
        self.assertEqual(preview["revision"],result["revision"])
        return initial,original,result["revision"]

    def test_roundtrip_all_formats(self):
        for path,managed in (("a.md",False),("a.txt",False),("a.docx",True),("a.odt",True)):
            p=path
            # Dry-run check only for the first history operation in this workspace.
            initial=self.ws.create(p,"# Private synthetic content\n**Old**",managed=managed)["revision"]
            original=(self.root/p).read_bytes()
            result=self.ws.replace(p,initial,"Old","New")
            snap=self.root/history.ENCRYPTED_DIRECTORY/history.filename(p,initial)
            self.assertTrue(snap.read_bytes().startswith(history_crypto.MAGIC))
            self.assertNotIn(original,snap.read_bytes())
            self.assertEqual(snap.stat().st_mode&0o777,0o600)
            self.assertEqual(self.ws.revisions(p)["snapshots"],[{"revision":initial,"bytes":len(original)}])
            self.ws.restore(p,result["revision"],initial)
            self.assertEqual((self.root/p).read_bytes(),original)
        self.assertFalse((self.root/history.DIRECTORY).exists())

    def test_wrong_key_new_revision_and_tamper_fail_closed(self):
        initial,original,current=self.change()
        wrong=Workspace(self.root,history_key=os.urandom(32))
        try:
            for fn in (lambda:wrong.revisions("a.md"),lambda:wrong.replace("a.md",current,"New","Changed"),lambda:wrong.restore("a.md",current,initial)):
                with self.assertRaises(DocumentError): fn()
            self.assertEqual(self.ws.read("a.md")["revision"],current)
        finally: wrong.close()
        file=self.root/history.ENCRYPTED_DIRECTORY/history.filename("a.md",initial)
        raw=file.read_bytes(); file.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(DocumentError): self.ws.restore("a.md",current,initial)
        self.assertEqual(self.ws.read("a.md")["revision"],current)

    def test_ciphertext_bound_to_path(self):
        initial,_,current=self.change()
        self.ws.create("b.md","Other synthetic document")
        d=self.root/history.ENCRYPTED_DIRECTORY
        a=d/history.filename("a.md",initial); b=d/history.filename("b.md",initial)
        b.write_bytes(a.read_bytes()); b.chmod(0o600)
        with self.assertRaises(DocumentError): self.ws.revisions("b.md")
        self.assertEqual(self.ws.read("a.md")["revision"],current)

    def test_mode_conflict(self):
        initial,_,current=self.change()
        plain=Workspace(self.root,history_enabled=True)
        try:
            with self.assertRaises(DocumentError): plain.replace("a.md",current,"New","Other")
            self.assertFalse((self.root/history.DIRECTORY).exists())
        finally: plain.close()

    def test_cli_key_file_history(self):
        key=Path(self.temp.name)/"key"; key.write_bytes(self.key); key.chmod(0o600)
        base=[sys.executable,"-m","documentor","--root",str(self.root),"--history-key-file",str(key)]
        def call(*args,data=None):
            r=subprocess.run([*base,*args],input=data,text=True,capture_output=True,check=True)
            return json.loads(r.stdout)
        initial=call("create","cli.md",data="Original")["revision"]
        changed=call("replace","cli.md","--expected",initial,data=json.dumps({"old":"Original","new":"Revised"}))
        self.assertEqual(call("revisions","cli.md")["snapshots"][0]["revision"],initial)
        call("restore","cli.md","--expected",changed["revision"],"--revision",initial)
        self.assertEqual(call("read","cli.md")["text"],"Original")

if __name__=="__main__": unittest.main()
