"""Synthetic runtime-policy diagnostic tests; no host fingerprinting or exec."""
import contextlib
import hashlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from ucli import managed_launcher, signed_managed_launcher, runtime_guard


class RuntimePolicyDiagnosticsTests(unittest.TestCase):
    def test_exact_equality_and_single_observation(self):
        observe = Mock(return_value={"fingerprint": "fixture"})
        runtime_guard.require_runtime({"fingerprint": "fixture"}, observe)
        observe.assert_called_once_with()

    def test_mismatch_fails_closed(self):
        with self.assertRaises(runtime_guard.RuntimeFingerprintMismatch):
            runtime_guard.require_runtime({"a": 1}, lambda: {"a": 2})

    def test_observation_errors_are_sanitized(self):
        for error in (OSError("private path"), ValueError("private path"),
                      RecursionError("private path")):
            with self.subTest(error=type(error)):
                with self.assertRaises(runtime_guard.RuntimeObservationRefused) as raised:
                    runtime_guard.require_runtime({}, Mock(side_effect=error))
                self.assertNotIn("private path", str(raised.exception))
                self.assertTrue(raised.exception.__suppress_context__)

    def test_policy_refuses_before_observation_on_wrong_digest_or_schema(self):
        for module, schema in ((managed_launcher, 3), (signed_managed_launcher, 6)):
            with self.subTest(module=module.__name__):
                for wrong_schema in (False, True):
                    policy = {"schema_version": schema if not wrong_schema else 99,
                              "runtime": {}, "releases": {}}
                    if schema == 6:
                        policy["signing"] = {}
                    raw = json.dumps(policy).encode()
                    digest = hashlib.sha256(raw).hexdigest() if wrong_schema else "0" * 64
                    with patch.object(module, "_read_private", return_value=raw), \
                         patch.object(module, "_runtime") as observe:
                        with self.assertRaises(ValueError):
                            module._policy("fixture", digest)
                        observe.assert_not_called()

    def test_policy_runtime_refusal_blocks_both_variants(self):
        for module, schema in ((managed_launcher, 3), (signed_managed_launcher, 6)):
            policy = {"schema_version": schema, "runtime": {"fixture": 1}, "releases": {}}
            if schema == 6:
                policy["signing"] = {}
            raw = json.dumps(policy).encode()
            digest = hashlib.sha256(raw).hexdigest()
            with self.subTest(module=module.__name__):
                with patch.object(module, "_read_private", return_value=raw), \
                     patch.object(module, "_runtime", return_value={"fixture": 2}):
                    with self.assertRaises(runtime_guard.RuntimeFingerprintMismatch):
                        module._policy("fixture", digest)
                with patch.object(module, "_read_private", return_value=raw), \
                     patch.object(module, "_runtime", side_effect=OSError("private")):
                    with self.assertRaises(runtime_guard.RuntimeObservationRefused):
                        module._policy("fixture", digest)

    def test_cli_only_emits_fixed_codes(self):
        for module in (managed_launcher, signed_managed_launcher):
            for error, expected in (
                (runtime_guard.RuntimeObservationRefused("private path"),
                 "runtime-observation-refused"),
                (runtime_guard.RuntimeFingerprintMismatch("private path"),
                 "runtime-fingerprint-mismatch"),
            ):
                with self.subTest(module=module.__name__, error=type(error)):
                    out, err = io.StringIO(), io.StringIO()
                    with patch.object(module, "launch", side_effect=error), \
                         contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = module.main(["private workspace", "private policy", "0"*64, "--", "--version"])
                    self.assertEqual(rc, 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertEqual(err.getvalue(), "managed UCLI launcher refused [" + expected +
                                     "]; inspect private state\n")
                    self.assertNotIn("private path", err.getvalue())


if __name__ == "__main__":
    unittest.main()
