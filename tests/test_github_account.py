import concurrent.futures
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from ucli import github_account as gh


class GithubAccountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "profiles.json"
        self.rows = [
            {"owner": "owner-a", "alias": "work", "provider": "github",
             "principal_id": "101", "target_id": "201",
             "credential_slot": "slot-a", "operations": ["identity-read"]},
            {"owner": "owner-b", "alias": "work", "provider": "github",
             "principal_id": "102", "target_id": "202",
             "credential_slot": "slot-b", "operations": ["identity-read"]},
        ]
        self.args = self.write()

    def write(self):
        raw = json.dumps({"schema_version": 1, "profiles": self.rows}).encode()
        self.path.write_bytes(raw)
        return str(self.path), hashlib.sha256(raw).hexdigest()

    def test_fixed_endpoint_and_immutable_id_not_login(self):
        calls = []
        def bind(slot):
            calls.append(slot)
            def get(url):
                calls.append(url)
                return b'{"id":101,"login":"renamed","private":"redact-me"}'
            return get
        result = gh.exercise(*self.args, "owner-a", "work", bind)
        self.assertEqual(calls, ["slot-a", gh.IDENTITY_URL])
        self.assertTrue(result["fixture_binding_matched"])
        for key in ("provider_authenticated", "authorization_verified",
                    "credential_accessed", "target_verified", "production_authorized",
                    "remote_execution_allowed"):
            self.assertFalse(result[key])
        for marker in ("renamed", "redact-me", "slot-a", "101", "201"):
            self.assertNotIn(marker, json.dumps({k:v for k,v in result.items()
                                                 if k != "manifest_sha256"}))

    def test_cross_account_wrong_identity_and_malformed_denied(self):
        for raw in [b'{"id":102,"login":"same-label"}', b'{"id":true}',
                    b'{"id":"101"}', b'{"id":101.0}', b'{"id":101,"id":102}',
                    b'{"id":101,"extra":NaN}', b'[]', b'', b'x'*(gh.MAX_RESPONSE+1)]:
            with self.subTest(raw=raw[:50]), self.assertRaisesRegex(
                    ValueError, "^GitHub synthetic identity exchange refused$"):
                gh.exercise(*self.args, "owner-a", "work", lambda _: lambda url:raw)

    def test_invalid_routes_and_unallowed_operation_never_bind(self):
        for args in [("unknown","work"), ("owner-a","wrong")]:
            with patch("builtins.print") as p:
                with self.assertRaises(ValueError):
                    gh.exercise(*self.args,*args,lambda _:self.fail("unexpected bind"))
                p.assert_not_called()
        self.rows[0]["operations"]=["repositories-read"]
        with self.assertRaises(ValueError):
            gh.exercise(*self.write(),"owner-a","work",lambda _:self.fail("unexpected bind"))

    def test_concurrent_independent_bindings(self):
        barrier=threading.Barrier(2,timeout=5)
        def run(owner, slot, identity):
            def bind(s):
                self.assertEqual(s,slot)
                def get(url):
                    self.assertEqual(url,gh.IDENTITY_URL)
                    barrier.wait()
                    return json.dumps({"id":identity}).encode()
                return get
            return gh.exercise(*self.args,owner,"work",bind)["profile_position"]
        with patch("socket.socket",side_effect=AssertionError("network")), \
             patch("subprocess.Popen",side_effect=AssertionError("process")), \
             concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a=pool.submit(run,"owner-a","slot-a",101)
            b=pool.submit(run,"owner-b","slot-b",102)
            self.assertEqual((a.result(timeout=8),b.result(timeout=8)),(1,2))

    def test_fixture_error_redacted(self):
        def bind(_):
            raise RuntimeError("private marker")
        with self.assertRaisesRegex(ValueError, "^GitHub synthetic identity exchange refused$"):
            gh.exercise(*self.args,"owner-a","work",bind)
