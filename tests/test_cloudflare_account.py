import concurrent.futures
import hashlib
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from ucli import accounts, cloudflare_account as cf


def profile(owner, alias, token, target, slot):
    return {"owner": owner, "alias": alias, "provider": "cloudflare",
            "principal_id": token * 32, "target_id": target * 32,
            "credential_slot": slot, "operations": ["pages-read"]}


def payload(result, **extra):
    return json.dumps(dict(success=True, errors=[], result=result, **extra)).encode()


def page(count):
    return payload([{"private": "never returned"}] * count,
                   result_info={"page": 1, "per_page": 10, "count": count})


class CloudflareProtocolTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "profiles.json"
        self.rows = [profile("owner-a", "work", "a", "b", "slot-a"),
                     profile("owner-b", "work", "c", "d", "slot-b")]
        self.args = self.write()

    def write(self):
        raw = json.dumps({"schema_version": 1, "profiles": self.rows}).encode()
        self.path.write_bytes(raw)
        return str(self.path), hashlib.sha256(raw).hexdigest()

    def exchange(self, responses, owner="owner-a", alias="work"):
        calls = []
        def bind(slot):
            calls.append(slot)
            def get(url):
                calls.append(url)
                item = next(responses)
                if isinstance(item, Exception):
                    raise item
                return item
            return get
        return calls, lambda: cf.exercise(*self.args, owner, alias, bind)

    def test_exact_route_and_redacted_result(self):
        calls, run = self.exchange(iter([payload({"id": "a"*32, "status": "active"}), page(2)]))
        result = run()
        base = cf.ORIGIN + "/accounts/" + "b"*32
        self.assertEqual(calls, ["slot-a", base+"/tokens/verify",
                                 base+"/pages/projects?page=1&per_page=10"])
        self.assertEqual(result["sample_count"], 2)
        self.assertTrue(result["synthetic_only"])
        for key in ("provider_authenticated", "authorization_verified",
                    "credential_accessed", "production_authorized", "remote_execution_allowed"):
            self.assertFalse(result[key])
        for value in ("slot-a", "a"*32, "b"*32, "never returned"):
            self.assertNotIn(value, json.dumps(result))

    def test_two_concurrent_routes_no_global_state(self):
        barrier = threading.Barrier(2, timeout=5)
        def execute(owner, slot, token, target, count):
            calls = []
            def bind(got_slot):
                self.assertEqual(got_slot, slot)
                def get(url):
                    calls.append(url)
                    self.assertTrue(url.startswith(cf.ORIGIN+"/accounts/"+target*32+"/"))
                    if url.endswith("/tokens/verify"):
                        barrier.wait()
                        return payload({"id": token*32, "status": "active"})
                    return page(count)
                return get
            result = cf.exercise(*self.args, owner, "work", bind)
            self.assertEqual(len(calls), 2)
            return result["profile_position"], result["sample_count"]
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("process")), \
             concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(execute, "owner-a", "slot-a", "a", "b", 1)
            b = pool.submit(execute, "owner-b", "slot-b", "c", "d", 3)
            self.assertEqual(a.result(timeout=8), (1, 1))
            self.assertEqual(b.result(timeout=8), (2, 3))

    def test_wrong_inactive_expired_or_future_identity_blocks_second_read(self):
        for token in [{"id":"c"*32,"status":"active"},
                      {"id":"a"*32,"status":"disabled"},
                      {"id":"a"*32,"status":"active","expires_on":"2000-01-01T00:00:00Z"},
                      {"id":"a"*32,"status":"active","not_before":"2999-01-01T00:00:00Z"},
                      {"id":"a"*32,"status":"active","expires_on":None}]:
            calls, run = self.exchange(iter([payload(token), page(1)]))
            with self.subTest(token=token), self.assertRaises(ValueError):
                run()
            self.assertEqual(len(calls), 2)

    def test_bad_route_never_binds(self):
        calls, run = self.exchange(iter([]), owner="unknown")
        with self.assertRaises(ValueError):
            run()
        self.assertEqual(calls, [])
        self.rows[0]["operations"] = ["account-read"]
        self.args = self.write()
        calls, run = self.exchange(iter([]))
        with self.assertRaises(ValueError):
            run()
        self.assertEqual(calls, [])

    def test_duplicate_token_identity_different_slot_rejected(self):
        self.rows[1]["principal_id"] = self.rows[0]["principal_id"]
        with self.assertRaises(ValueError):
            accounts.list_profiles(*self.write())

    def test_malformed_response_and_transport_errors_sanitized(self):
        for raw in [RuntimeError("private marker"), b'{"success":true,"success":true}',
                    b"x"*(cf.MAX_RESPONSE+1), b'{"success":false,"errors":[],"result":null}',
                    b'{"success":true,"errors":[{"message":"private marker"}],"result":{}}']:
            calls, run = self.exchange(iter([raw]))
            with self.assertRaises(ValueError) as error:
                run()
            self.assertNotIn("private marker", str(error.exception))
            self.assertEqual(len(calls), 2)

    def test_invalid_page_count_and_metadata_denied(self):
        for raw in [page(11), payload([], result_info={"page":2,"per_page":10,"count":0}),
                    payload([], result_info={"page":1,"per_page":10,"count":1}),
                    payload([], result_info={"page":True,"per_page":10,"count":0})]:
            calls, run = self.exchange(iter([payload({"id":"a"*32,"status":"active"}), raw]))
            with self.assertRaises(ValueError):
                run()
            self.assertEqual(len(calls), 3)
