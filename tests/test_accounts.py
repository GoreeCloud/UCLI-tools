import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ucli import accounts
from ucli.cli import main


def fixture():
    return {"schema_version": 1, "profiles": [
        {"owner": "owner-a", "alias": "work", "provider": "github",
         "principal_id": "101", "target_id": "201", "credential_slot": "slot-a",
         "operations": ["identity-read", "repositories-read"]},
        {"owner": "owner-a", "alias": "personal", "provider": "github",
         "principal_id": "102", "target_id": "202", "credential_slot": "slot-b",
         "operations": ["identity-read"]},
        {"owner": "owner-b", "alias": "work", "provider": "cloudflare",
         "principal_id": "a"*32, "target_id": "b"*32, "credential_slot": "slot-c",
         "operations": ["pages-read"]},
        {"owner": "owner-b", "alias": "personal", "provider": "cloudflare",
         "principal_id": "c"*32, "target_id": "d"*32, "credential_slot": "slot-d",
         "operations": ["account-read"]}]}


class AccountsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "profiles.json"

    def write(self, model=None, raw=None):
        data = raw if raw is not None else json.dumps(model).encode()
        self.path.write_bytes(data)
        return str(self.path), hashlib.sha256(data).hexdigest()

    def test_inventory_and_four_exact_routes(self):
        args = self.write(fixture())
        inventory = accounts.list_profiles(*args)
        self.assertEqual(inventory["provider_counts"], {"github": 2, "cloudflare": 2})
        self.assertEqual(inventory["owner_count"], 2)
        for i, row in enumerate(fixture()["profiles"], 1):
            result = accounts.plan(*args, row["owner"], row["alias"],
                                   row["provider"], row["operations"][0])
            self.assertEqual(result["profile_position"], i)
            self.assertFalse(result["provider_authenticated"])
            self.assertFalse(result["credential_accessed"])
            self.assertFalse(result["authorization_verified"])
            self.assertFalse(result["remote_execution_allowed"])
            self.assertFalse(result["production_authorized"])
            self.assertEqual(set(result), {"schema_version", "manifest_sha256",
                "provider_authenticated", "credential_accessed", "authorization_verified",
                "remote_execution_allowed", "production_authorized", "kind",
                "profile_position", "provider", "operation"})

    def test_wrong_owner_provider_operation_or_alias(self):
        args = self.write(fixture())
        for selector in [("owner-c","work","github","identity-read"),
                         ("owner-a","work","cloudflare","pages-read"),
                         ("owner-a","personal","github","repositories-read"),
                         ("owner-a","missing","github","identity-read"),
                         ("owner-a","work","github","write")]:
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                accounts.plan(*args, *selector)

    def test_duplicate_routes_or_slots(self):
        for field, value in [("alias","work"), ("credential_slot","slot-a")]:
            model = fixture()
            model["profiles"][1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                accounts.list_profiles(*self.write(model))

    def test_malformed_or_secret_fields_are_denied(self):
        for field, value in [("token","not-a-real-secret"), ("provider", []),
                             ("operations",[{}]), ("principal_id", "not-an-id"),
                             ("owner","../path"), ("credential_slot","UPPER"),
                             ("operations",["identity-read","identity-read"])]:
            model = fixture()
            model["profiles"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                accounts.list_profiles(*self.write(model))

    def test_digest_and_duplicate_json_keys(self):
        args = self.write(fixture())
        with self.assertRaises(ValueError):
            accounts.list_profiles(args[0], "0"*64)
        with self.assertRaises(ValueError):
            accounts.list_profiles(*self.write(raw=b'{"schema_version":1,"schema_version":1,"profiles":[]}'))

    def test_limits_and_schema(self):
        for model in [{"schema_version":True,"profiles":fixture()["profiles"]},
                      {"schema_version":1,"profiles":[]},
                      {"schema_version":1,"profiles":fixture()["profiles"]*17}]:
            with self.assertRaises(ValueError):
                accounts.list_profiles(*self.write(model))

    def test_cli_no_network_process_or_sensitive_output(self):
        args = self.write(fixture())
        out, err = io.StringIO(), io.StringIO()
        with patch("subprocess.run", side_effect=AssertionError("process")), \
             patch("subprocess.Popen", side_effect=AssertionError("process")), \
             patch("socket.socket", side_effect=AssertionError("network")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["accounts","plan",*args,"owner-a","work","github","identity-read"]),0)
            self.assertEqual(main(["accounts","plan",*args,"owner-a","private-unknown","github","identity-read"]),1)
        self.assertNotIn("owner-a", out.getvalue())
        self.assertNotIn("slot-a", out.getvalue())
        self.assertNotIn("private-unknown", err.getvalue())
