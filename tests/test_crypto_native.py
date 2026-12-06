import contextlib
import io
import json
import unittest
from unittest.mock import patch
from ucli import crypto_native as native, registry
from ucli.cli import main


class NativeCryptoTests(unittest.TestCase):
    def test_openssl_kem_allowlist(self):
        b = b"  { 1.2.3, ML-KEM-768, MLKEM768 } @ default\n  X25519MLKEM768 @ default\n  RSA @ default\n"
        self.assertEqual(native._tokens("openssl-kem", b), ["ml-kem-768", "mlkem768", "x25519mlkem768"])

    def test_tls_groups_exact_not_substring(self):
        b = b"X25519:MLKEM768:fakeX25519MLKEM768:SecP384r1MLKEM1024\n"
        self.assertEqual(native._tokens("openssl-tls-groups", b), ["mlkem768", "secp384r1mlkem1024"])

    def test_ssh_and_empty_allowlist(self):
        self.assertEqual(native._tokens("openssh-kex", b"curve25519-sha256\n"), [])
        self.assertEqual(native._tokens("openssh-kex", b"sntrup761x25519-sha512@openssh.com\n"), ["sntrup761x25519-sha512@openssh.com"])

    def test_malformed_oversize_and_nonascii(self):
        for b in (b"", b"x"*32769, b"x\n\nq", b"private /path", b"\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                native._tokens("openssh-kex", b)
        with self.assertRaises(ValueError):
            native._tokens("openssl-kem", b"MLKEM768 @ unknown-provider")

    def test_unsupported_no_execution(self):
        with patch.object(native.sys, "platform", "win32"), patch.object(native, "_query", side_effect=AssertionError("must not execute")):
            r = native.discover()
        self.assertTrue(all(x["state"] == "unknown" and x["reason"] == "unsupported-platform" for x in r["probes"]))

    def test_failure_never_means_absence(self):
        with patch.object(native.sys, "platform", "linux"), patch.object(native, "_query", side_effect=[([], None), (None, "probe-unavailable"), (["mlkem768x25519-sha256"], None)]):
            r = native.discover()
        self.assertEqual(r["probes"][0]["reported_pq_identifiers"], [])
        self.assertIsNone(r["probes"][1]["reported_pq_identifiers"])
        self.assertEqual(r["probes"][1]["state"], "unknown")
        self.assertFalse(r["effective_configuration_assessed"])
        self.assertFalse(r["live_negotiation_verified"])

    def test_untrusted_binary_refused(self):
        with patch.object(native, "_trusted", return_value=False), patch.object(native.subprocess, "Popen", side_effect=AssertionError("must not execute")):
            self.assertEqual(native._query("openssh-kex"), (None, "trusted-executable-unavailable"))

    def test_cli_shape_and_registry(self):
        with patch.object(native, "_query", return_value=(None, "probe-unavailable")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["crypto", "discover"]), 0)
        self.assertFalse(json.loads(out.getvalue())["deployment_compliance_assessed"])
        row = registry.describe("ucli.crypto.discover")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "required-unqualified")
        self.assertFalse(row["remote_execution_allowed"])
        self.assertFalse(row["mesh"]["production_authorized"])
