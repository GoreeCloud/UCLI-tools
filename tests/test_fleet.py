import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from ucli import fleet, manifest
from ucli.cli import main
import contextlib
import io

class FleetTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "payload"
        self.root.mkdir()
        self.approval = self.root.parent / "approval.json"
        self.commit = "a" * 40
        self.platform = patch("ucli.fleet.sys.platform", "linux")
        self.machine = patch("ucli.fleet.platform.machine", return_value="x86_64")
        self.platform.start(); self.machine.start()
        self.addCleanup(self.platform.stop); self.addCleanup(self.machine.stop)
        for name in fleet.REQUIRED:
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes((self.commit + "\n").encode() if name == "SOURCE-COMMIT" else b"fixture")
        self.obj = {"schema_version":1,"kind":"ucli-fleet-bundle","platform":"linux-amd64",
                    "source_commit":self.commit,"payload":manifest.snapshot(self.root)}
        self.digest = self.write()
    def write(self):
        b = json.dumps(self.obj).encode()
        self.approval.write_bytes(b)
        return hashlib.sha256(b).hexdigest()
    def verify(self):
        return fleet.verify(self.root, self.approval, self.digest)
    def test_clean_no_execution_or_network(self):
        with patch("subprocess.run", side_effect=AssertionError), patch("socket.socket", side_effect=AssertionError):
            r = self.verify()
        self.assertTrue(r["ok"])
        self.assertFalse(r["provenance_verified"])
        self.assertFalse(r["activation_authorized"])
    def test_changed_binary(self):
        (self.root/"tools/adm/gc-adm").write_bytes(b"changed")
        self.assertEqual(self.verify()["changed_count"], 1)
        self.assertFalse(self.verify()["ok"])
    def test_missing_and_extra(self):
        (self.root/"LICENSE").unlink()
        (self.root/"unexpected").write_bytes(b"unexpected")
        r = self.verify()
        self.assertEqual((r["missing_count"],r["added_count"]), (1,1))
    def test_unapproved_manifest(self):
        self.obj["source_commit"] = "b"*40
        self.write()
        with self.assertRaises(ValueError): self.verify()
    def test_wrong_commit_binding(self):
        self.obj["source_commit"] = "b"*40
        self.digest = self.write()
        with self.assertRaises(ValueError): self.verify()
    def test_missing_required_payload_member(self):
        self.obj["payload"]["files"] = [x for x in self.obj["payload"]["files"] if x["path"]!="tools/adm/gc-adm"]
        self.digest = self.write()
        with self.assertRaises(ValueError): self.verify()
    def test_platform_refusal(self):
        with patch("ucli.fleet.platform.machine",return_value="arm64"):
            with self.assertRaises(ValueError): self.verify()
    def test_duplicate_keys(self):
        b = b'{"schema_version":1,"schema_version":1}'
        self.approval.write_bytes(b);self.digest=hashlib.sha256(b).hexdigest()
        with self.assertRaises(ValueError): self.verify()
    def test_cli_exit_and_redaction(self):
        (self.root/"private-name").write_bytes(b"x")
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            rc=main(["fleet","verify",str(self.root),str(self.approval),self.digest])
        self.assertEqual(rc,1)
        self.assertNotIn("private-name",out.getvalue())
