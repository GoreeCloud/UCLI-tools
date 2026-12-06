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
        valid = {"schema_version": 1, "dav_root": "/dav/spaces/fictional-space/GoreeCloud", "manifest": "/approved.json", "manifest_sha256": "a"*64, "helper_sha256": "b"*64}
        # Absolute path syntax varies by platform; use native path.
        from pathlib import Path
        valid["manifest"] = str(Path.cwd() / "approved.json")
        self.assertEqual(headless.config_values(valid), valid)
        for root in ("https://example.invalid", "/dav/spaces/x/Other", "/dav/spaces/../GoreeCloud", "/dav/spaces/x/GoreeCloud/"):
            with self.assertRaises(ValueError):
                headless.config_values({**valid, "dav_root": root})
        with self.assertRaises(ValueError):
            headless.config_values({**valid, "helper": "/unknown"})

    def test_cli_refusal_and_registry(self):
        out = io.StringIO()
        with patch("ucli.headless.audit_opencloud", return_value=headless.receipt()), contextlib.redirect_stdout(out):
            self.assertEqual(main(["wiki", "audit-opencloud", "private-config"]), 1)
        self.assertNotIn("private-config", out.getvalue())
        row = registry.describe("ucli.wiki.audit-opencloud")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "required-unqualified")
        self.assertFalse(row["remote_execution_allowed"])
