"""Actual subprocess tests using a fictional, disposable helper only."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import context_source


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux worker only")
class ContextSourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.helper = self.home / ".local/bin/gc-services"
        self.helper.parent.mkdir(parents=True)
        self.log = self.home / "calls"
        self.mode = self.home / "mode"
        self.mode.write_text("clean")
        self.script = '''#!/usr/bin/env python3
import hashlib,json,os,pathlib,sys,time
home=pathlib.Path(os.environ["HOME"])
assert not any(k in os.environ for k in ("DISPLAY","WAYLAND_DISPLAY","DBUS_SESSION_BUS_ADDRESS"))
with (home/"calls").open("a") as log:
 log.write(json.dumps(sys.argv[1:])+"\\n")
if sys.argv[1:]==["--version"]:
 print("gc-services 0.3.10");sys.exit(0)
assert len(sys.argv)==8 and sys.argv[1:4]==["transfer","opencloud","snapshot"]
assert sys.argv[4]=="--path" and sys.argv[6]=="--output"
root="/dav/spaces/synthetic/GoreeCloud/"
assert sys.argv[5].startswith(root)
name=sys.argv[5][len(root):]
assert name in NAMES
mode=(home/"mode").read_text()
if mode=="outage":
 print("private fictional path",file=sys.stderr);sys.exit(1)
if mode=="timeout": time.sleep(3)
raw=("Synthetic "+name).encode()
if mode=="drift": raw+=b" changed"
if mode=="oversize": raw=b"x"*(512*1024+1)
out=pathlib.Path(sys.argv[7])
assert not out.exists()
out.write_bytes(raw)
print(json.dumps({"etag":"fixture","file_id":"fixture","size":len(raw),"sha256":"0"*64 if mode=="bad-meta" else hashlib.sha256(raw).hexdigest()}))
'''.replace("NAMES", repr(context_source.RECORDS))
        self.helper.write_text(self.script)
        self.helper.chmod(0o700)
        self.manifest = self.home / "manifest.json"
        self.files = {n: sha(("Synthetic " + n).encode()) for n in context_source.RECORDS}
        self.config = self.home / "config.json"
        self.save()

    def save(self):
        self.manifest.write_text(json.dumps({"schema_version": 1, "files": self.files}))
        self.manifest.chmod(0o600)
        self.values = {"schema_version": 1, "dav_root": "/dav/spaces/synthetic/GoreeCloud",
                       "manifest": str(self.manifest), "manifest_sha256": sha(self.manifest.read_bytes()),
                       "helper_sha256": sha(self.helper.read_bytes())}
        self.config.write_text(json.dumps(self.values))
        self.config.chmod(0o600)
        self.pin = sha(self.config.read_bytes())

    def acquire(self, approved=True, pin=None):
        with patch("ucli.context_source.Path.home", return_value=self.home):
            return context_source.acquire_context(self.config, self.pin if pin is None else pin,
                                                  approved=approved)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_actual_fixed_order_and_no_content_on_stdout(self):
        stdout = io.StringIO()
        with (patch.dict(os.environ, {"DISPLAY": "fictional", "DBUS_SESSION_BUS_ADDRESS": "fictional"}),
              contextlib.redirect_stdout(stdout)):
            result = self.acquire()
        self.assertEqual(stdout.getvalue(), "")
        self.assertNotIn("Synthetic", repr(result))
        self.assertEqual(tuple(result), context_source.RECORDS)
        self.assertEqual(result["Directive.md"], b"Synthetic Directive.md")
        self.assertEqual(self.calls()[0], ["--version"])
        self.assertEqual([x[4] for x in self.calls()[1:]],
                         [self.values["dav_root"] + "/" + n for n in context_source.RECORDS])
        with self.assertRaises(TypeError):
            result["Directive.md"] = b"changed"

    def test_approval_and_config_pin_before_process(self):
        for approved, pin in ((False, self.pin), (1, self.pin), (True, "0" * 64)):
            with self.assertRaises(context_source.AcquisitionRefused):
                self.acquire(approved, pin)
        self.assertEqual(self.calls(), [])

    def test_wrong_scope_and_manifest_before_process(self):
        self.files["../outside.md"] = "0" * 64
        self.save()
        with self.assertRaises(context_source.AcquisitionRefused):
            self.acquire()
        self.assertEqual(self.calls(), [])
        del self.files["../outside.md"]
        self.save()
        self.values["dav_root"] = "/dav/spaces/synthetic/Other"
        self.config.write_text(json.dumps(self.values))
        with self.assertRaises(context_source.AcquisitionRefused):
            self.acquire(pin=sha(self.config.read_bytes()))
        self.assertEqual(self.calls(), [])

    def test_private_inputs_and_helper_pin(self):
        self.config.chmod(0o644)
        with self.assertRaises(context_source.AcquisitionRefused):
            self.acquire()
        self.config.chmod(0o600)
        self.manifest.chmod(0o644)
        with self.assertRaises(context_source.AcquisitionRefused):
            self.acquire()
        self.manifest.chmod(0o600)
        self.helper.write_text(self.script + "\n# changed")
        with self.assertRaises(context_source.AcquisitionRefused):
            self.acquire()
        self.assertEqual(self.calls(), [])

    def test_drift_outage_oversize_and_recovery(self):
        for mode in ("drift", "outage", "oversize", "bad-meta"):
            self.log.unlink(missing_ok=True)
            self.mode.write_text(mode)
            with self.assertRaisesRegex(context_source.AcquisitionRefused,
                                        "^AI-OS context acquisition refused$"):
                self.acquire()
            self.assertEqual(len(self.calls()), 2)
        self.log.unlink()
        self.mode.write_text("clean")
        self.assertEqual(len(self.acquire()), 8)
        self.assertEqual(len(self.calls()), 9)

    def test_actual_timeout_stops_without_retry(self):
        self.mode.write_text("timeout")
        with patch("ucli.context_source.PER_READ", 0.2):
            with self.assertRaises(context_source.AcquisitionRefused):
                self.acquire()
        self.assertEqual(len(self.calls()), 2)
        self.mode.write_text("clean")
        self.assertEqual(len(self.acquire()), 8)


if __name__ == "__main__":
    unittest.main()
