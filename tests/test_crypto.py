import contextlib
import io
import json
import unittest
from unittest.mock import patch

from ucli import crypto, registry
from ucli.cli import main


class CryptoReferenceTests(unittest.TestCase):
    def test_static_unique_roles_and_identifiers(self):
        r = crypto.inventory()
        pairs = [(a["purpose"], a["algorithm"]) for a in r["algorithms"]]
        self.assertEqual(pairs, sorted(set(pairs)))
        self.assertEqual(r["kind"], "static-algorithm-reference")
        self.assertFalse(r["live_negotiation_verified"])
        self.assertFalse(r["deployment_compliance_assessed"])

    def test_hybrid_not_authentication(self):
        for name in ("X25519MLKEM768", "mlkem768x25519-sha256",
                     "sntrup761x25519-sha512@openssh.com"):
            r = crypto.classify("key-establishment", name)
            self.assertTrue(r["recognized"])
            self.assertEqual(r["classification"]["category"], "hybrid-key-establishment")
            self.assertFalse(r["live_negotiation_verified"])
            self.assertFalse(crypto.classify("signature", name)["recognized"])

    def test_classical_rsa_and_elliptic_curve(self):
        for name in ("RSA-2048", "rsa-4096", "ed25519", "ecdsa-p256"):
            r = crypto.classify("signature", name)
            self.assertEqual(r["classification"]["quantum_outlook"], "quantum-vulnerable")
        self.assertTrue(crypto.classify("key-establishment", "x25519")["recognized"])

    def test_standard_roles(self):
        self.assertTrue(crypto.classify("key-establishment", "ML-KEM-768")["recognized"])
        self.assertFalse(crypto.classify("signature", "ML-KEM-768")["recognized"])
        self.assertTrue(crypto.classify("signature", "ML-DSA-65")["recognized"])
        self.assertFalse(crypto.classify("key-establishment", "ML-DSA-65")["recognized"])

    def test_cipher_and_kdf_not_public_key(self):
        r = crypto.classify("symmetric-encryption", "TLS_AES_128_GCM_SHA256")
        self.assertEqual(r["classification"]["category"], "symmetric")
        r = crypto.classify("key-derivation", "argon2id")
        self.assertEqual(r["classification"]["quantum_outlook"], "parameters-required")

    def test_unknown_non_secret_value_not_echoed(self):
        r = crypto.classify("hash", "fictional-reference")
        self.assertFalse(r["recognized"])
        self.assertIsNone(r["classification"])
        self.assertNotIn("fictional-reference", json.dumps(r))

    def test_invalid_tokens(self):
        for value in ("", "x"*65, "line\nbreak", "nonascii\u00e9", "path/like", "x y"):
            with self.assertRaises(ValueError) as ctx:
                crypto.classify("hash", value)
            self.assertEqual(str(ctx.exception), "invalid non-secret algorithm reference")
        with self.assertRaisesRegex(ValueError, "^unknown algorithm purpose$"):
            crypto.classify("unknown-purpose", "rsa-2048")

    def test_runtime_is_metadata_not_probe(self):
        r = crypto.runtime()
        self.assertEqual(r["kind"], "python-tls-runtime-metadata")
        self.assertEqual(r["pq_algorithm_support"], "not-assessed")
        self.assertEqual(r["native_ssh_support"], "not-assessed")
        self.assertEqual(r["service_configuration"], "not-assessed")
        self.assertFalse(r["live_negotiation_verified"])

    def test_cli_and_no_network_or_process(self):
        for args in (["crypto","inventory"], ["crypto","runtime"],
                     ["crypto","classify","signature","rsa-2048"]):
            out = io.StringIO()
            with patch("socket.socket", side_effect=AssertionError("network")), \
                 patch("subprocess.run", side_effect=AssertionError("process")), \
                 contextlib.redirect_stdout(out):
                self.assertEqual(main(args), 0)
            self.assertFalse(json.loads(out.getvalue())["deployment_compliance_assessed"])

    def test_registry_denies_remote_and_production(self):
        for name in ("inventory", "classify", "runtime"):
            r = registry.describe("ucli.crypto."+name)["capabilities"][0]
            self.assertFalse(r["remote_execution_allowed"])
            self.assertFalse(r["mesh"]["production_authorized"])
            self.assertEqual(r["mesh"]["state"], "development-qualified" if name == "classify" else "required-unqualified")
            if name == "classify":
                self.assertEqual(r["scope"], "synthetic-status-only")
