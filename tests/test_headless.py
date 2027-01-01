import contextlib
import hashlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

from ucli import headless, registry
from ucli.cli import main

def encode(x):
    return json.dumps(x).encode()

class HeadlessTests(unittest.TestCase):
    def setUp(self):
        self.rel = "AI-OS/CORE/INDEX.md"
        self.doc = b"# Index\n[Authority](../../Directive.md)\n"
        self.model = {"schema_version": 1, "files": {self.rel: hashlib.sha256(self.doc).hexdigest()}}
        self.dirs = {"": {"AI-OS": "folder", "Directive.md": "file"},
                     "AI-OS": {"CORE": "folder"}, "AI-OS/CORE": {"INDEX.md": "file"}}
        self.calls = []

    def transport(self, op, rel, timeout):
        self.calls.append((op, rel))
        self.assertIn(op, ("list", "snapshot"))
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 25)
        if op == "list":
            values = self.dirs[rel]
            return encode({"entries": [{"name": k, "type": v} for k, v in values.items()], "depth": 1, "count": len(values)}), b""
        self.assertEqual(rel, self.rel)
        return self.doc, encode({"etag": "fixture", "file_id": "fixture", "sha256": hashlib.sha256(self.doc).hexdigest(), "size": len(self.doc)})

    def test_clean(self):
        x = headless.audit(self.model, self.transport)
        self.assertTrue(x["ok"])
        self.assertEqual((x["files_verified"], x["links_checked"], x["inventories_verified"]), (1, 1, 2))
        self.assertFalse(x["snapshot_atomic"])

    def test_drift_never_reads_changed_links(self):
        self.doc = b"[private](../../private/nested/file)"
        x = headless.audit(self.model, self.transport)
        self.assertEqual(x["changed"], 1)
        self.assertFalse(x["ok"])
        self.assertNotIn(("list", "private"), self.calls)
        self.assertEqual(x["links_checked"], 0)

    def test_missing_and_unexpected(self):
        self.dirs["AI-OS/CORE"] = {"OTHER.md": "file"}
        x = headless.audit(self.model, self.transport)
        self.assertEqual((x["missing"], x["unexpected"]), (1, 1))
        self.assertFalse(x["ok"])
        self.assertNotIn(("snapshot", self.rel), self.calls)

    def test_link_missing(self):
        del self.dirs[""]["Directive.md"]
        x = headless.audit(self.model, self.transport)
        self.assertEqual(x["links_missing"], 1)
        self.assertFalse(x["ok"])

    def test_escape(self):
        self.doc = b"[escape](../../../outside)"
        self.model["files"][self.rel] = hashlib.sha256(self.doc).hexdigest()
        self.assertEqual(headless.audit(self.model, self.transport)["links_invalid"], 1)

    def test_unexpected_category_not_read(self):
        self.dirs["AI-OS"]["OTHER"] = "folder"
        x = headless.audit(self.model, self.transport)
        self.assertFalse(x["ok"])
        self.assertNotIn(("list", "AI-OS/OTHER"), self.calls)

    def test_bad_manifest_no_calls(self):
        for model in ({"schema_version": True, "files": self.model["files"]},
                      {"schema_version": 1, "files": {"../outside.md": "a"*64}},
                      {"schema_version": 1, "files": {"AI-OS/CORE/a.md": "a"*64, "AI-OS/CORE/A.md": "b"*64}}):
            self.assertFalse(headless.audit(model, self.transport)["ok"])
        self.assertEqual(self.calls, [])

    def test_malformed_listing(self):
        for raw in (b'{"depth":1,"depth":1,"entries":[],"count":0}', encode({"depth": 1, "entries": [{"name": "../x", "type": "folder"}], "count": 1})):
            self.assertEqual(headless.audit(self.model, lambda *a: (raw,b""))["status"], "refused")

    def test_wrong_snapshot_digest(self):
        def bad(op, rel, timeout):
            raw, meta = self.transport(op, rel, timeout)
            if op == "snapshot":
                m = json.loads(meta); m["sha256"] = "0"*64; meta = encode(m)
            return raw, meta
        self.assertEqual(headless.audit(self.model, bad)["status"], "refused")

    def test_inventory_changes(self):
        def change(op, rel, timeout):
            if op == "list" and rel == "AI-OS/CORE" and (op, rel) in self.calls:
                self.dirs[rel]["NEW.md"] = "file"
            return self.transport(op, rel, timeout)
        x = headless.audit(self.model, change)
        self.assertEqual(x["inventories_changed"], 1)
        self.assertFalse(x["ok"])

    def test_outage_and_recovery(self):
        def unavailable(*a):
            raise subprocess.TimeoutExpired("private", 1)
        failed = headless.audit(self.model, unavailable)
        self.assertEqual(failed["status"], "refused")
        self.assertNotIn("private", json.dumps(failed))
        self.assertTrue(headless.audit(self.model, self.transport)["ok"])

    def test_deadline(self):
        with patch("ucli.headless.time.monotonic", side_effect=[0, 241]):
            self.assertFalse(headless.audit(self.model, self.transport)["ok"])
        self.assertEqual(self.calls, [])

    def test_config_root_and_fields(self):
        valid = {"schema_version": 1, "dav_root": "/dav/spaces/fictional-space", "manifest": "/approved.json", "manifest_sha256": "a"*64, "helper_sha256": "b"*64}
        # Absolute path syntax varies by platform; use native path.
        from pathlib import Path
        valid["manifest"] = str(Path.cwd() / "approved.json")
        self.assertEqual(headless.config_values(valid), valid)
        for root in ("https://example.invalid", "/dav/spaces/x/Other", "/dav/spaces/..", "/dav/spaces/x/", "/dav/spaces/"):
            with self.assertRaises(ValueError):
                headless.config_values({**valid, "dav_root": root})
        with self.assertRaises(ValueError):
            headless.config_values({**valid, "helper": "/unknown"})

    def test_cli_refusal_and_registry(self):
        out = io.StringIO()
        with patch("ucli.headless.audit_drive", return_value=headless.receipt()), contextlib.redirect_stdout(out):
            self.assertEqual(main(["wiki", "audit-drive", "private-config"]), 1)
        self.assertNotIn("private-config", out.getvalue())
        row = registry.describe("ucli.wiki.audit-drive")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "development-qualified")
        self.assertEqual(row["mesh"]["contract"], "ucli.wiki.audit-drive")
        self.assertEqual(row["scope"], "synthetic-status-only")
        self.assertEqual(row["arguments"], ["config"])
        self.assertFalse(row["mesh"]["production_authorized"])
        self.assertFalse(row["remote_execution_allowed"])


# Real process boundary using a disposable synthetic helper. Never enroll
# credentials, contact a service, or execute an operator's actual helper.
import os
import sys
import tempfile
from pathlib import Path

@unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only helper boundary")
class HelperProcessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.helper = self.home / ".local/bin/gc-services"
        self.helper.parent.mkdir(parents=True)
        self.script = """#!/usr/bin/env python3
import hashlib,json,os,pathlib,sys
assert not any(k in os.environ for k in ('DISPLAY','WAYLAND_DISPLAY','DBUS_SESSION_BUS_ADDRESS'))
if sys.argv[1:] == ['--version']:
 print('gc-services 0.3.17-dev');sys.exit(0)
assert len(sys.argv)==8 and sys.argv[1:3]==['transfer','drive']
op,flag,path,flag2,output=sys.argv[3:]
assert flag=='--path' and flag2=='--output' and op in ('list','snapshot')
root='/dav/spaces/synthetic'
assert path==root or path.startswith(root+'/')
rel=path[len(root):].lstrip('/')
p=pathlib.Path(output)
assert not p.exists()
if op=='list':
 entries={'':[('AI-OS','folder'),('Directive.md','file')], 'AI-OS':[('CORE','folder')], 'AI-OS/CORE':[('INDEX.md','file')]}[rel]
 p.write_text(json.dumps({'entries':[{'name':n,'type':t} for n,t in entries],'depth':1,'count':len(entries)}))
 print('verified listing')
else:
 assert rel=='AI-OS/CORE/INDEX.md'
 raw=b'# Index\\n[Authority](../../Directive.md)\\n'
 p.write_bytes(raw)
 print(json.dumps({'etag':'fixture','file_id':'fixture','sha256':hashlib.sha256(raw).hexdigest(),'size':len(raw)}))
"""
        self.helper.write_text(self.script, encoding="utf-8")
        self.helper.chmod(0o700)
        manifest = self.home / "approved.json"
        raw = b"# Index\n[Authority](../../Directive.md)\n"
        manifest.write_bytes(encode({"schema_version": 1, "files": {"AI-OS/CORE/INDEX.md": hashlib.sha256(raw).hexdigest()}}))
        manifest.chmod(0o600)
        self.config = self.home / "config.json"
        self.values = {"schema_version": 1, "dav_root": "/dav/spaces/synthetic", "manifest": str(manifest),
                       "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
                       "helper_sha256": hashlib.sha256(self.helper.read_bytes()).hexdigest()}
        self.save_config()

    def save_config(self):
        self.config.write_bytes(encode(self.values))
        self.config.chmod(0o600)

    def audit(self):
        with patch("ucli.headless.Path.home", return_value=self.home):
            return headless.audit_drive(self.config)

    def test_real_synthetic_process_and_scrubbed_env(self):
        with patch.dict(os.environ, {"DISPLAY": "synthetic", "DBUS_SESSION_BUS_ADDRESS": "synthetic"}):
            result = self.audit()
        self.assertTrue(result["ok"])
        self.assertEqual(result["files_verified"], 1)
        self.assertEqual(result["links_checked"], 1)

    def test_wrong_helper_pin_refuses_before_process(self):
        self.values["helper_sha256"] = "0"*64
        self.save_config()
        with patch("ucli.headless.subprocess.run", side_effect=AssertionError("must not run")):
            self.assertFalse(self.audit()["ok"])

    def test_private_config_and_manifest_permissions(self):
        self.config.chmod(0o644)
        with patch("ucli.headless.subprocess.run", side_effect=AssertionError("must not run")):
            self.assertFalse(self.audit()["ok"])
            self.config.chmod(0o600)
            Path(self.values["manifest"]).chmod(0o644)
            self.assertFalse(self.audit()["ok"])

    def pin_version(self, version):
        self.helper.write_text(self.script.replace("gc-services 0.3.17-dev", version), encoding="utf-8")
        self.values["helper_sha256"] = hashlib.sha256(self.helper.read_bytes()).hexdigest()
        self.save_config()

    def test_pinned_reviewed_versions(self):
        for version in sorted(headless.HELPER_VERSIONS):
            with self.subTest(version):
                self.pin_version(version)
                self.assertTrue(self.audit()["ok"])

    def test_reconciled_helper_requires_exact_digest(self):
        self.pin_version("gc-services 0.3.23-dev")
        self.assertTrue(self.audit()["ok"])
        self.helper.write_text(self.helper.read_text() + "\n# changed bytes\n")
        with patch("ucli.headless.subprocess.run", side_effect=AssertionError("must not run")):
            self.assertFalse(self.audit()["ok"])

    def test_pinned_but_wrong_version(self):
        for version in ("gc-services 0.3.99", "gc-services 0.3.1", "gc-services 0.3.17", "gc-services 0.3.16-dev", "gc-services 0.3.17-dev0"):
            with self.subTest(version):
                self.pin_version(version)
                self.assertEqual(self.audit()["status"], "refused")
