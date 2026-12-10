import contextlib
import io
import json
import unittest
from unittest.mock import patch

from ucli import credential, registry
from ucli.cli import main

class CredentialNamingTests(unittest.TestCase):
    def test_expected_name(self):
        result = credential.recommend("Example Service", "api-token", "Read Only")
        self.assertEqual(result["recommended_entry_name"], "Example Service — API Token — Read Only")
        self.assertFalse(result["vault_accessed"])
        self.assertFalse(result["credential_created"])
        self.assertFalse(result["independent_recovery_review_required"])

    def test_scope_omission_and_recovery(self):
        for code in credential.RECOVERY:
            result = credential.recommend("Example Vault", code, "-")
            self.assertEqual(result["recommended_entry_name"], "Example Vault — " + credential.PURPOSES[code])
            self.assertTrue(result["independent_recovery_review_required"])

    def test_all_purposes(self):
        for code, label in credential.PURPOSES.items():
            with self.subTest(code=code):
                self.assertEqual(credential.recommend("Example", code, "Test")["recommended_entry_name"], "Example — " + label + " — Test")

    def test_reject_unsafe_shapes_and_unknown_purpose(self):
        for value in ("", "x"*65, "a\nb", "a\tb", "https://example.test", "x@example.test", "a  b", "a—b", "a\x00b", "a\u202eb", "-"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    credential.recommend(value, "password", "-")
        with self.assertRaises(ValueError):
            credential.recommend("Example", "not-a-purpose", "-")
        with self.assertRaises(ValueError):
            credential.recommend("Example", "password", "a/b")
        with self.assertRaises(ValueError):
            credential.recommend("Example", "other", "-")

    def test_cli_error_does_not_echo_invalid_label(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["credential", "name", "synthetic@invalid-label", "password", "-"])
        self.assertEqual(rc, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("synthetic@invalid-label", err.getvalue())

    def test_cli_local_only(self):
        out = io.StringIO()
        with patch("socket.socket", side_effect=AssertionError("network")), patch("subprocess.run", side_effect=AssertionError("process")), patch("builtins.open", side_effect=AssertionError("file")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["credential", "name", "Example", "password", "-"]), 0)
        self.assertEqual(json.loads(out.getvalue())["recommended_entry_name"], "Example — Password")

    def test_mesh_only_synthetic_status_qualified(self):
        row = registry.describe("ucli.credential.name")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "development-qualified")
        self.assertEqual(row["mesh"]["contract"], "ucli.credential.name")
        self.assertEqual(row["scope"], "synthetic-status-only")
        self.assertEqual(row["arguments"], ["service", "purpose", "scope"])
        self.assertFalse(row["mesh"]["production_authorized"])
        self.assertFalse(row["remote_execution_allowed"])
