import hashlib,json,os,platform,subprocess,sys,tempfile,unittest
from pathlib import Path
from ucli import fleet_signature as fs
@unittest.skipUnless(sys.platform=="linux" and platform.machine().lower() in ("x86_64","amd64"),"Linux AMD64 signed fleet fixtures")
class SignatureTests(unittest.TestCase):
    def setUp(self):
        previous=os.umask(0o077)
        self.addCleanup(os.umask,previous)
        self.t=tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.p=Path(self.t.name)
        self.m=self.p/"manifest.json";self.m.write_bytes(b"synthetic release manifest fixture")
        self.trust=self.p/"allowed-signers"
        self.key=self.p/"test-key";self.other=self.p/"other-key"
        for k in (self.key,self.other):
            subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(k)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.trust.write_text("fixture namespaces="+chr(34)+fs.PURPOSE+chr(34)+" "+self.key.with_suffix(".pub").read_text().split()[0]+" "+self.key.with_suffix(".pub").read_text().split()[1]+"\n")
        self.sign(self.key,fs.PURPOSE)
        self.mp=self.sha(self.m);self.tp=self.sha(self.trust)
    def sha(self,p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def sign(self,key,purpose):
        self.sig=self.m.with_suffix(".json.sig")
        if self.sig.exists():self.sig.unlink()
        subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(key),"-n",purpose,str(self.m)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.sig.chmod(0o600)
    def verify(self,**kw):
        args=dict(manifest=self.m,signature=self.sig,trust=self.trust,principal="fixture",manifest_pin=self.mp,trust_pin=self.tp);args.update(kw)
        return fs.verify(**args)
    def test_valid(self):
        r=self.verify();self.assertTrue(r["signature_verified"]);self.assertFalse(r["activation_authorized"])
    def test_tampered_manifest(self):
        self.m.write_bytes(self.m.read_bytes()+b" ")
        with self.assertRaises(ValueError):self.verify(manifest_pin=self.sha(self.m))
    def test_wrong_signer(self):
        self.sign(self.other,fs.PURPOSE)
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_purpose(self):
        self.sign(self.key,"goreecloud-cli-adm-release-v1")
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_principal(self):
        with self.assertRaises(ValueError):self.verify(principal="other")
    def test_wrong_manifest_pin(self):
        with self.assertRaises(ValueError):self.verify(manifest_pin="0"*64)
    def test_wrong_trust_pin(self):
        with self.assertRaises(ValueError):self.verify(trust_pin="0"*64)
    def test_revoked_signer(self):
        self.trust.write_text("fixture "+self.other.with_suffix(".pub").read_text())
        with self.assertRaises(ValueError):self.verify(trust_pin=self.sha(self.trust))
    def test_tampered_signature(self):
        self.sig.write_bytes(b"not a signature")
        with self.assertRaises(ValueError):self.verify()
    def test_missing_signature(self):
        self.sig.unlink()
        with self.assertRaises(OSError):self.verify()
    def test_symlink_trust(self):
        l=self.p/"link";l.symlink_to(self.trust)
        with self.assertRaises(OSError):self.verify(trust=l)
    def test_insecure_trust(self):
        self.trust.chmod(0o644)
        with self.assertRaises(ValueError):self.verify()
if __name__=="__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
