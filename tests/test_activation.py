import hashlib
import json
import os
import platform
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import activation, selection, fleet, manifest
import test_selection

@unittest.skipUnless(sys.platform == "linux" and platform.machine().lower() in ("x86_64","amd64"), "Linux AMD64 only")
class ActivationTests(unittest.TestCase):
    setUp = test_selection.SelectionTests.setUp
    def activate(self, slot, state="absent", apply=True):
        return activation.activate(str(self.root),slot,*self.refs[slot],state,"c"*64,apply=apply)
    def recover(self, slot, state):
        return activation.recover(str(self.root),slot,*self.refs[slot],state,"c"*64,apply=True)
    def test_preview_does_not_execute(self):
        with patch("ucli.activation._probe",side_effect=AssertionError):
            self.assertFalse(self.activate(self.a,apply=False)["applied"])
    def test_failed_health_leaves_state(self):
        with patch("ucli.activation._probe",side_effect=ValueError("probe refused")):
            with self.assertRaises(ValueError): self.activate(self.a)
        self.assertEqual(selection.status(str(self.root))["state_sha256"],"absent")
    def test_update_recovery_and_launch(self):
        with patch("ucli.activation._probe",return_value={"fixed_checks":5}) as probe:
            a=self.activate(self.a);b=self.activate(self.b,a["state_sha256"])
            r=self.recover(self.a,b["state_sha256"])
            self.assertEqual(r["health"],{"fixed_checks":5})
            result=activation.launch_check(str(self.root),self.refs[self.a][0],r["state_sha256"],"c"*64)
            self.assertEqual(result["health"]["fixed_checks"],5)
            self.assertEqual(probe.call_count,4)
    def test_stale_launch_does_not_execute(self):
        with patch("ucli.activation._probe",return_value={}):
            a=self.activate(self.a)
        with patch("ucli.activation._probe",side_effect=AssertionError):
            with self.assertRaises(ValueError):
                activation.launch_check(str(self.root),self.refs[self.a][0],"0"*64,"c"*64)
    def test_failed_rollback_preserves_selected(self):
        with patch("ucli.activation._probe",return_value={}):
            a=self.activate(self.a);b=self.activate(self.b,a["state_sha256"])
        with patch("ucli.activation._probe",side_effect=ValueError):
            with self.assertRaises(ValueError):self.recover(self.a,b["state_sha256"])
        self.assertEqual(selection.status(str(self.root))["state_sha256"],b["state_sha256"])
    def test_malformed_catalog_hash_refused(self):
        with self.assertRaises(ValueError):
            activation.activate(str(self.root),self.a,*self.refs[self.a],"absent","not-a-hash",apply=True)
    def test_owner_mode_and_executable(self):
        slot=self.releases/self.a
        for p in slot.rglob("*"):p.chmod(0o700 if p.is_dir() else 0o600)
        with self.assertRaisesRegex(ValueError,"executable"):activation._modes(slot)
        (slot/"tools/adm/gc-adm").chmod(0o700)
        activation._modes(slot)
        (slot/"LICENSE").chmod(0o644)
        with self.assertRaisesRegex(ValueError,"owner-private"):activation._modes(slot)
    def test_catalog_drift(self):
        ref={"slot":self.a,"approval_sha256":self.refs[self.a][1]}
        with patch("ucli.activation._modes"),patch("ucli.activation._command",side_effect=[b"1.0",b"2.0",b"formats",b"3.0",b"{}"]):
            with self.assertRaisesRegex(ValueError,"catalog mismatch"):activation._probe(self.root,ref,"c"*64)

    def test_post_probe_payload_drift_refused(self):
        def mutate(root, ref, digest):
            (self.releases/self.a/"LICENSE").write_bytes(b"changed during probe")
            return {"fixed_checks":5}
        with patch("ucli.activation._probe",side_effect=mutate):
            with self.assertRaisesRegex(ValueError,"drift"):self.activate(self.a)
        self.assertEqual(selection.status(str(self.root))["state_sha256"],"absent")
