import hashlib,json,os,platform,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from ucli import fleet, manifest, artifact_selection as selection, signed_managed_launcher as ml, signed_lifecycle as sl, fleet_signature as fs

@unittest.skipUnless(sys.platform=="linux" and platform.machine().lower() in ("x86_64","amd64"),"Linux AMD64 signed fleet fixtures")
class SignedLifecycle(unittest.TestCase):
    def setUp(self):
        previous=os.umask(0o077)
        self.addCleanup(os.umask,previous)
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)/"workspace";self.root.mkdir(mode=0o700)
        (self.root/"artifact-layout").write_bytes(selection.LAYOUT)
        for n in ("releases","approvals","trust"):(self.root/n).mkdir(mode=0o700)
        self.key=Path(t.name)/"fixture-key"
        subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(self.key)],check=True)
        self.trust=self.root/"trust/allowed-signers"
        self.trust.write_text("fixture namespaces="+chr(34)+fs.PURPOSE+chr(34)+" "+self.key.with_suffix(".pub").read_text())
        self.refs={};self.source="a"*40
        for slot in ("a","b"):
            payload=self.root/"releases"/slot;payload.mkdir(mode=0o700)
            for n in fleet.REQUIRED:
                p=payload/n;p.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
                p.write_bytes((self.source+"\n").encode() if n=="SOURCE-COMMIT" else ("fixture-"+slot).encode())
                p.chmod(0o700 if n=="tools/adm/gc-adm" else 0o600)
            p=self.approval(slot)
            p.write_text(json.dumps({"schema_version":1,"kind":"ucli-fleet-bundle","platform":"linux-amd64","source_commit":self.source,"payload":manifest.snapshot(payload)}))
            aid=self.sha(p);p.rename(self.approval(aid));p=self.approval(aid)
            payload.rename(self.root/"releases"/aid)
            setattr(self,slot,aid)
            subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-f",str(self.key),"-n",fs.PURPOSE,str(p)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            self.sig(aid).chmod(0o600)
            self.refs[aid]={"approval_sha256":aid,"catalog_sha256":"c"*64,"source_commit":self.source}
        self.policy=Path(t.name)/"policy.json"
        self.obj={"schema_version":6,"runtime":{"fixture":True},"releases":self.refs,"signing":{"principal":"fixture","trust_sha256":self.sha(self.trust),"verifier_files":{}}}
        self.rewrite()
        for p in (patch.object(ml,"_runtime",return_value={"fixture":True}),patch("ucli.native_guard.reject_injection_environment"),patch("ucli.ssh_guard.check")):
            p.start();self.addCleanup(p.stop)
        p=patch("ucli.activation._probe",return_value={"fixed_checks":5})
        self.probe=p.start();self.addCleanup(p.stop)
    def sha(self,p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def approval(self,s):return self.root/"approvals"/(s+".json")
    def sig(self,s):return self.root/"approvals"/(s+".json.sig")
    def rewrite(self):
        self.policy.write_text(json.dumps(self.obj));self.pin=self.sha(self.policy)
    def state(self):return selection.status(str(self.root))
    def admit(self,s):return sl.admit(str(self.root),self.policy,self.pin,s)
    def change(self,s,expected="absent",apply=True,rollback=False):return sl.change(str(self.root),self.policy,self.pin,s,expected,apply,rollback)
    def launch(self):
        with patch("os.execv",side_effect=RuntimeError("fixture exec")) as e:
            with self.assertRaisesRegex(RuntimeError,"fixture exec"):ml.launch(str(self.root),self.policy,self.pin,["--version"])
            self.assertEqual(e.call_count,1)
    def denied_launch(self):
        with patch("os.execv",side_effect=AssertionError("unexpected exec")) as e:
            with self.assertRaises((ValueError,OSError)):ml.launch(str(self.root),self.policy,self.pin,["--version"])
            e.assert_not_called()
    def test_signed_admission(self):
        self.assertTrue(self.admit(self.a)["signature_verified"])
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_signed_preview(self):
        self.assertFalse(self.change(self.a,apply=False)["applied"])
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_signed_lifecycle(self):
        a=self.change(self.a);self.launch()
        b=self.change(self.b,a["state_sha256"]);self.launch()
        c=self.change(self.a,b["state_sha256"],rollback=True);self.launch()
        self.assertEqual(c["selection"]["active"]["slot"],self.a)
        self.assertEqual(self.probe.call_count,6)
    def test_unsigned_activation(self):
        self.sig(self.a).unlink()
        with self.assertRaises(OSError):self.change(self.a)
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_unsigned_preview(self):
        self.sig(self.a).unlink()
        with self.assertRaises(OSError):self.change(self.a,apply=False)
        self.probe.assert_not_called()
    def test_unsigned_managed_launch(self):
        self.change(self.a);self.probe.reset_mock();self.sig(self.a).unlink()
        self.denied_launch();self.probe.assert_not_called()
    def test_unsigned_recovery(self):
        a=self.change(self.a);b=self.change(self.b,a["state_sha256"])
        self.probe.reset_mock();self.sig(self.a).unlink()
        with self.assertRaises(OSError):self.change(self.a,b["state_sha256"],rollback=True)
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],b["state_sha256"])
    def test_legacy_selection_cannot_launch_unsigned(self):
        self.sig(self.a).unlink()
        (self.root/"selection.json").write_text(json.dumps({"schema_version":1,"active":{"slot":self.source,"approval_sha256":self.a},"previous":None}))
        self.denied_launch();self.probe.assert_not_called()
    def test_old_policy_refused(self):
        self.obj.pop("signing");self.obj["schema_version"]=3;self.rewrite()
        with self.assertRaises(ValueError):self.change(self.a)
        self.probe.assert_not_called()
    def test_changed_trust(self):
        self.change(self.a);self.probe.reset_mock();self.trust.write_bytes(self.trust.read_bytes()+b"# drift\n")
        self.denied_launch();self.probe.assert_not_called()
    def test_signature_drift_during_activation(self):
        def mutate(*args):
            self.sig(self.a).write_bytes(b"invalid")
            return {"fixed_checks":5}
        self.probe.side_effect=mutate
        with self.assertRaises(ValueError):self.change(self.a)
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_signature_drift_during_launch(self):
        self.change(self.a)
        def mutate(*args):
            self.sig(self.a).write_bytes(b"invalid")
            return {"fixed_checks":5}
        self.probe.side_effect=mutate;self.denied_launch()
    def test_payload_drift(self):
        self.change(self.a);self.probe.reset_mock()
        (self.root/"releases"/self.a/"LICENSE").write_bytes(b"changed")
        self.denied_launch();self.probe.assert_not_called()
    def test_admission_rejects_environment_before_policy(self):
        with patch("ucli.native_guard.reject_injection_environment",side_effect=ValueError("override refused")), patch.object(ml,"_policy") as policy:
            with self.assertRaisesRegex(ValueError,"override refused"):self.admit(self.a)
            policy.assert_not_called()
        self.probe.assert_not_called()
    def test_change_rejects_environment_before_policy(self):
        with patch("ucli.native_guard.reject_injection_environment",side_effect=ValueError("override refused")), patch.object(ml,"_policy") as policy:
            with self.assertRaisesRegex(ValueError,"override refused"):self.change(self.a)
            policy.assert_not_called()
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_signature_timeout_refuses_before_probe(self):
        with patch("ucli.fleet_signature.subprocess.run",side_effect=subprocess.TimeoutExpired("fixture",10)):
            with self.assertRaisesRegex(ValueError,"verification timed out"):self.change(self.a)
        self.probe.assert_not_called()
        self.assertEqual(self.state()["state_sha256"],"absent")
    def test_same_source_distinct_artifacts(self):
        self.assertNotEqual(self.a,self.b)
        a=self.change(self.a);b=self.change(self.b,a["state_sha256"])
        self.assertEqual(b["selection"]["active"]["source_commit"],b["selection"]["previous"]["source_commit"])
    def test_wrong_source_binding(self):
        self.refs[self.a]["source_commit"]="b"*40;self.rewrite()
        with self.assertRaises(ValueError):self.admit(self.a)
    def test_wrong_artifact_binding(self):
        self.refs[self.a]["approval_sha256"]=self.b;self.rewrite()
        with self.assertRaises(ValueError):self.admit(self.a)
    def test_missing_marker(self):
        (self.root/"artifact-layout").unlink()
        with self.assertRaises(OSError):self.admit(self.a)
    def test_verifier_guard_refuses_before_signature(self):
        with patch("ucli.ssh_guard.check",side_effect=ValueError("verifier drift")),patch("ucli.fleet_signature.verify") as verify:
            with self.assertRaisesRegex(ValueError,"verifier drift"):self.change(self.a)
            verify.assert_not_called()
        self.probe.assert_not_called()
if __name__=="__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
