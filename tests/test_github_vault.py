import json
import unittest
from unittest.mock import patch
from ucli import github_vault

ID = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
ORIGIN = "https://vault.example.test"
EMAIL = "synthetic@example.test"
TOKEN = "github_pat_" + "FAKE_TEST_VALUE_" * 3


def raw(obj):
    return json.dumps(obj).encode()


class VaultSelectorTests(unittest.TestCase):
    def item(self, **overrides):
        return raw(dict({"id": ID, "type": 1, "deletedDate": None,
                         "login": {"password": TOKEN}}, **overrides))

    def status(self, **overrides):
        return raw(dict({"status": "unlocked", "serverUrl": ORIGIN, "userEmail": EMAIL}, **overrides))

    def test_exact_login_selection(self):
        self.assertEqual(github_vault._select(self.item(), ID), TOKEN)

    def test_wrong_id_type_deleted_or_missing_password(self):
        for obj in (self.item(id=OTHER), self.item(type=2),
                    self.item(type=True), self.item(deletedDate="synthetic"),
                    self.item(login={}), self.item(login={"password": "ghp_fake"})):
            with self.subTest(), self.assertRaises(ValueError):
                github_vault._select(obj, ID)

    def test_reject_bad_uuid_and_duplicate_json(self):
        for value in ("", "name", "../item"):
            with self.assertRaises(ValueError):
                github_vault._select(self.item(), value)
        with self.assertRaisesRegex(ValueError, "^Vault response refused$"):
            github_vault._select(b'{"id":"one","id":"two"}', ID)

    def test_oversized_nonobject_and_invalid_utf8(self):
        for obj in (b"x" * 65537, b"[]", b"\xff"):
            with self.assertRaises(ValueError):
                github_vault._select(obj, ID)

    def test_fixed_status_and_exact_get_only(self):
        calls = []
        def run(args):
            calls.append(args)
            return (0, self.status() if args == ["status"] else self.item())
        self.assertEqual(github_vault._retrieve(run, ID, ORIGIN, EMAIL), TOKEN)
        self.assertEqual(calls, [["status"], ["get", "item", ID]])

    def test_locked_wrong_origin_wrong_account_no_item_read(self):
        for state in (self.status(status="locked"), self.status(serverUrl="https://other.example.test"),
                      self.status(userEmail="other@example.test")):
            calls = []
            def run(args):
                calls.append(args)
                return 0, state
            with self.assertRaises(ValueError):
                github_vault._retrieve(run, ID, ORIGIN, EMAIL)
            self.assertEqual(calls, [["status"]])

    def test_provider_failure_no_fallback(self):
        calls = []
        def run(args):
            calls.append(args)
            return 1, TOKEN.encode()
        with self.assertRaisesRegex(ValueError, "^Vault status unavailable$"):
            github_vault._retrieve(run, ID, ORIGIN, EMAIL)
        self.assertEqual(calls, [["status"]])

    def test_item_failure_never_echoed(self):
        def run(args):
            return (0, self.status()) if args == ["status"] else (1, TOKEN.encode())
        with self.assertRaisesRegex(ValueError, "^Exact vault item unavailable$"):
            github_vault._retrieve(run, ID, ORIGIN, EMAIL)

    def test_noninteractive_refused_before_provider(self):
        with patch.object(github_vault.sys, "platform", "linux"), patch.object(github_vault.os, "getuid", return_value=1000, create=True), patch.object(github_vault.sys.stdin, "isatty", return_value=False), patch.object(github_vault, "_provider") as provider:
            with self.assertRaisesRegex(ValueError, "Private interactive terminal required"):
                github_vault.verify_vault()
            provider.assert_not_called()
