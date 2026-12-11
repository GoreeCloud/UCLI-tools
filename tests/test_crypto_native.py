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

    def test_signature_exact_allowlist_and_role_separation(self):
        raw = (b"{ 1.2.3, ML-DSA-44, MLDSA44 } @ default\n"
               b"{ 1.2.4, SLH-DSA-SHAKE-256f } @ default\n"
               b"RSA @ default\nMLKEM768 @ default\nfakeMLDSA65 @ default\n")
        self.assertEqual(native._tokens("openssl-signature", raw),
                         ["ml-dsa-44", "mldsa44", "slh-dsa-shake-256f"])
        self.assertEqual(native._tokens("openssl-kem", raw), ["mlkem768"])
        self.assertEqual(native._tokens("openssl-signature", b"ED25519 @ default\n"), [])
        self.assertEqual(native._tokens("openssl-signature", b"{ 1.2.3, RSA-SHA2-512/224 } @ default\nMLDSA65 @ default\n"), ["mldsa65"])
        with self.assertRaises(ValueError):
            native._tokens("openssl-signature", b"/arbitrary/path @ default\n")
        for bad in (b"MLDSA65 @ unknown\n", b"MLDSA65\n", b"MLDSA65 @ default\n\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                native._tokens("openssl-signature", bad)

    def test_signature_all_standard_variants(self):
        names = [f"SLH-DSA-{f}-{n}{v}" for f in ("SHA2", "SHAKE")
                 for n in (128, 192, 256) for v in ("s", "f")]
        names += [f"ML-DSA-{n}" for n in (44, 65, 87)]
        raw = ("\n".join(x + " @ default" for x in names) + "\n").encode()
        self.assertEqual(native._tokens("openssl-signature", raw), sorted(x.lower() for x in names))

    def test_signature_query_separate_and_unknown(self):
        with patch.object(native.sys, "platform", "linux"), patch.object(native, "_query", return_value=(None, "probe-unavailable")) as query:
            result = native.signatures()
        query.assert_called_once_with("openssl-signature")
        self.assertEqual(result["probes"], [{"probe": "openssl-signature", "state": "unknown",
                                            "reported_pq_identifiers": None, "reason": "probe-unavailable"}])
        self.assertFalse(result["live_negotiation_verified"])
        self.assertFalse(result["effective_configuration_assessed"])
        with patch.object(native.sys, "platform", "win32"), patch.object(native, "_query", side_effect=AssertionError("must not execute")):
            self.assertEqual(native.signatures()["probes"][0]["reason"], "unsupported-platform")

    def test_signature_cli_registry_and_legacy_discovery(self):
        with patch.object(native.sys, "platform", "linux"), patch.object(native, "_query", return_value=([], None)) as query:
            self.assertEqual(len(native.discover()["probes"]), 3)
            self.assertEqual([c.args[0] for c in query.call_args_list], list(native._ESTABLISHMENT_PROBES))
        with patch.object(native, "_query", return_value=([], None)), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["crypto", "signatures"]), 0)
        self.assertEqual(json.loads(out.getvalue())["probes"][0]["probe"], "openssl-signature")
        row = registry.describe("ucli.crypto.signatures")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "required-unqualified")
        self.assertFalse(row["remote_execution_allowed"])
        self.assertFalse(row["mesh"]["production_authorized"])
