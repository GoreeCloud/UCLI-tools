import hashlib
import json
import os
import platform
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import test_selection
from ucli import managed_launcher as ml, selection


@unittest.skipUnless(sys.platform == "linux" and platform.machine().lower() in ("x86_64","amd64"), "Linux AMD64 only")
class LauncherTests(unittest.TestCase):
    def setUp(self):
        test_selection.SelectionTests.setUp(self)
        p=patch("ucli.runtime_guard.fingerprint",return_value={"sha256":"fixture"})
        p.start();self.addCleanup(p.stop)
        p=patch("ucli.native_guard.fingerprint",return_value={"sha256":"fixture"})
        p.start();self.addCleanup(p.stop)
        p=patch("ucli.native_guard.reject_injection_environment")
        p.start();self.addCleanup(p.stop)

    def policy(self, slots=None):
        allowed = self.root / "approvals"
        allowed.mkdir(mode=0o700, exist_ok=True)
        for slot in (self.a, self.b):
            p = allowed / (slot+".json")
            p.write_bytes(Path(self.refs[slot][0]).read_bytes())
            p.chmod(0o600)
        entries = {slot: {"approval_sha256": self.refs[slot][1], "catalog_sha256": "c"*64}
                   for slot in (slots or [self.a, self.b])}
        p = self.root / "policy.json"
        raw = json.dumps({"schema_version":3,"runtime":ml._runtime(),"releases":entries}).encode()
        p.write_bytes(raw)
        p.chmod(0o600)
        return p, hashlib.sha256(raw).hexdigest()

    def select(self, slot):
        return selection.select(str(self.root),slot,*self.refs[slot],"absent",apply=True)

    def test_no_selection(self):
        p,d = self.policy()
        with patch("os.execv",side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,"no selected"):ml.launch(str(self.root),p,d,["--version"])

    def test_policy_hash_mismatch(self):
        p,d = self.policy()
        self.select(self.a)
        with patch("os.execv",side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,"digest mismatch"):ml.launch(str(self.root),p,"0"*64,[])

    def test_unapproved_selection(self):
        p,d = self.policy([self.a])
        self.select(self.b)
        with patch("os.execv",side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,"outside"):ml.launch(str(self.root),p,d,[])

    def test_runtime_mismatch(self):
        p,d = self.policy()
        self.select(self.a)
        with patch("ucli.managed_launcher._runtime",return_value={}):
            with self.assertRaisesRegex(ValueError,"runtime"):ml.launch(str(self.root),p,d,[])

    def test_payload_drift(self):
        p,d = self.policy()
        self.select(self.a)
        (self.releases/self.a/"LICENSE").write_bytes(b"tampered")
        with patch("os.execv",side_effect=AssertionError):
            with self.assertRaises(ValueError):ml.launch(str(self.root),p,d,[])

    def test_exec_literal_arguments_lock(self):
        p,d = self.policy()
        self.select(self.a)
        args = ["text","count","file ; literal"]
        def execv(exe, argv):
            self.assertEqual(exe,sys.executable)
            self.assertEqual(argv[-3:],args)
            with self.assertRaisesRegex(ValueError,"busy"):
                selection.status(str(self.root))
            raise RuntimeError("fixture exec")
        with patch("ucli.activation._modes"),patch("ucli.activation._probe"),patch("os.execv",side_effect=execv):
            with self.assertRaisesRegex(RuntimeError,"fixture exec"):ml.launch(str(self.root),p,d,args)
        self.assertEqual(selection.status(str(self.root))["selection"]["active"]["slot"],self.a)

    def test_health_failure_no_exec(self):
        p,d = self.policy()
        self.select(self.a)
        with patch("ucli.activation._modes"),patch("ucli.activation._probe",side_effect=ValueError),patch("os.execv",side_effect=AssertionError):
            with self.assertRaises(ValueError):ml.launch(str(self.root),p,d,[])

    def test_nonprivate_approval(self):
        p,d = self.policy()
        self.select(self.a)
        (self.root/"approvals"/(self.a+".json")).chmod(0o644)
        with patch("os.execv",side_effect=AssertionError):
            with self.assertRaisesRegex(ValueError,"private"):ml.launch(str(self.root),p,d,[])
