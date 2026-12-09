import json
import stat
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from ucli import auth


class AuthDoctorTests(unittest.TestCase):
    def test_unsupported_never_probes(self):
        with patch.object(auth.sys, "platform", "win32"), patch.object(
            auth, "tpm_support", side_effect=AssertionError("probe")
        ):
            r = auth.doctor()
        self.assertEqual(r["status"], "unsupported")
        self.assertFalse(r["production_authorized"])

    def test_fixed_command_and_no_output(self):
        with patch.object(auth, "native_binary", return_value=True), patch.object(
            auth.subprocess, "run", return_value=SimpleNamespace(returncode=0)
        ) as run:
            self.assertEqual(auth.tpm_support(), "reported-supported")
        args, kw = run.call_args
        self.assertEqual(args[0], ["/usr/bin/systemd-creds", "--quiet", "has-tpm2"])
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(kw["stdout"], subprocess.DEVNULL)
        self.assertEqual(kw["stderr"], subprocess.DEVNULL)
        self.assertEqual(kw["timeout"], 3)
        self.assertNotIn("shell", kw)

    def test_probe_timeout_and_missing(self):
        with patch.object(auth, "native_binary", return_value=False), patch.object(
            auth.subprocess, "run", side_effect=AssertionError("unexpected")
        ):
            self.assertEqual(auth.tpm_support(), "unavailable")
        with patch.object(auth, "native_binary", return_value=True), patch.object(
            auth.subprocess, "run", side_effect=subprocess.TimeoutExpired("private", 3)
        ):
            self.assertEqual(auth.tpm_support(), "not-confirmed")

    def test_tpm_access_is_not_unseal(self):
        with patch.object(auth.os, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFCHR | 0o660)), patch.object(
            auth.os, "access", return_value=False
        ):
            self.assertEqual(auth.tpm_access(), "restricted")
        with patch.object(auth.os, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)):
            self.assertEqual(auth.tpm_access(), "not-confirmed")

    def test_host_key_metadata_only(self):
        good = SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_uid=0, st_nlink=1, st_size=32)
        with patch.object(auth.os, "stat", return_value=good), patch.object(
            auth.os, "open", side_effect=AssertionError("credential open")
        ):
            self.assertEqual(auth.host_key_metadata(), "expected-metadata")
            good.st_nlink = 2
            self.assertEqual(auth.host_key_metadata(), "unexpected-metadata")
            good.st_nlink = 1
            good.st_size = 0
            self.assertEqual(auth.host_key_metadata(), "unexpected-metadata")

    @unittest.skipUnless(auth.sys.platform.startswith("linux"), "Linux efivarfs flags")
    def test_secure_boot_bounded_and_closed(self):
        with patch.object(auth.os, "open", return_value=7), patch.object(
            auth.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)
        ), patch.object(auth.os, "read", return_value=b"\x07\x00\x00\x00\x01") as rd, patch.object(
            auth.os, "close"
        ) as close:
            self.assertEqual(auth.secure_boot(), "enabled")
            rd.assert_called_once_with(7, 6)
            close.assert_called_once_with(7)
        with patch.object(auth.os, "open", side_effect=PermissionError("private")):
            self.assertEqual(auth.secure_boot(), "unknown")

    def test_native_binary_metadata(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        with patch.object(auth.os, "stat", return_value=info):
            self.assertTrue(auth.native_binary("/usr/bin/rclone"))
            info.st_mode = stat.S_IFREG | 0o777
            self.assertFalse(auth.native_binary("/usr/bin/rclone"))

    def test_preflight_never_claims_operational_readiness(self):
        with patch.object(auth.sys, "platform", "linux"), patch.object(
            auth, "tpm_support", return_value="reported-supported"
        ), patch.object(auth, "tpm_access", return_value="restricted"), patch.object(
            auth, "host_key_metadata", return_value="expected-metadata"
        ), patch.object(auth, "secure_boot", return_value="disabled"), patch.object(
            auth, "native_binary", return_value=True
        ):
            r = auth.doctor()
        self.assertEqual(r["schema_version"], 2)
        self.assertEqual(r["status"], "preflight-only")
        self.assertEqual(r["tpm_canary_gate"], "owner-admin-review-required")
        self.assertEqual(r["credential_delivery"], "not-tested")
        self.assertEqual(r["mount_health"], "not-tested")
        self.assertFalse(r["production_authorized"])
        self.assertNotIn("/dev/", json.dumps(r))


    def test_absence_and_permission_distinct_without_read(self):
        for error, device, key in [
            (FileNotFoundError(), "device-not-present", "not-present"),
            (PermissionError(), "not-confirmed", "not-confirmed"),
        ]:
            with patch.object(auth.os, "stat", side_effect=error), patch.object(
                auth.os, "open", side_effect=AssertionError("unexpected read")
            ):
                self.assertEqual(auth.tpm_access(), device)
                self.assertEqual(auth.host_key_metadata(), key)

    def test_gate_never_returns_authorized_or_ready(self):
        cases = [
            ("unavailable", "device-not-present", "not-present", "systemd-creds-unavailable"),
            ("not-confirmed", "device-not-present", "not-present", "tpm-device-not-present"),
            ("not-confirmed", "restricted", "expected-metadata", "tpm-support-unconfirmed"),
            ("reported-supported", "restricted", "not-present", "existing-host-key-required"),
            ("reported-supported", "restricted", "unexpected-metadata", "host-key-metadata-unconfirmed"),
            ("reported-supported", "restricted", "expected-metadata", "owner-admin-review-required"),
            ("reported-supported", "not-confirmed", "expected-metadata", "tpm-access-unconfirmed"),
            ("reported-supported", "permitted-by-access-check", "expected-metadata", "synthetic-review-required"),
        ]
        for support, access, key, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(auth.canary_gate(support, access, key), expected)
