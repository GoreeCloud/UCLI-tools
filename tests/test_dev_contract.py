import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ucli import dev_contract, registry
from ucli.cli import main


class DevContractTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "contract.json"

    def review(self, model):
        raw = json.dumps(model).encode()
        self.path.write_bytes(raw)
        return dev_contract.review(str(self.path), hashlib.sha256(raw).hexdigest())

    def test_exact_metadata(self):
        result = self.review(dev_contract.expected_contract())
        self.assertTrue(result["ok"])
        self.assertEqual(result["compatible_tools"], 4)
        for key in ("source_provenance_verified", "installed_state_assessed",
                    "runtime_execution_verified", "remote_execution_allowed",
                    "production_authorized"):
            self.assertFalse(result[key])

    def test_reject_expansion_and_wrong_types(self):
        for changes in (
            {"remote_execution_allowed": True}, {"production_authorized": True},
            {"schema_version": True}, {"contract_version": 1.0},
            {"input_utf8_bytes_max": 65537}, {"execution": "remote"},
            {"owner": "private-owner"}, {"url": "https://example.invalid"},
            {"tools": []}, {"cancellation": "interrupt"},
        ):
            with self.subTest(changes=changes):
                result = self.review({**dev_contract.expected_contract(), **changes})
                self.assertFalse(result["ok"])
                self.assertNotIn("private-owner", json.dumps(result))
        model = dev_contract.expected_contract()
        model["tools"][0]["id"] = "private-tool"
        self.assertFalse(self.review(model)["ok"])

    def test_wrong_digest_and_duplicate_keys(self):
        self.path.write_bytes(b'{"schema_version":1,"schema_version":1}')
        self.assertFalse(dev_contract.review(str(self.path), "0" * 64)["ok"])
        self.assertFalse(dev_contract.review(str(self.path), hashlib.sha256(self.path.read_bytes()).hexdigest())["ok"])

    def test_missing_oversized_and_invalid_utf8(self):
        self.assertFalse(dev_contract.review(str(self.path), "0" * 64)["ok"])
        for raw in (b"x" * (256 * 1024 + 1), b"\xff"):
            self.path.write_bytes(raw)
            self.assertFalse(dev_contract.review(str(self.path), hashlib.sha256(raw).hexdigest())["ok"])

    def test_cli_discovery_never_dispatches(self):
        self.review(dev_contract.expected_contract())
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        out = io.StringIO()
        with patch("subprocess.run", side_effect=AssertionError("execution")), patch("socket.socket", side_effect=AssertionError("network")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["capability", "review-dev-tools", str(self.path), digest]), 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["capability", "review-dev-tools", str(self.path), "0" * 64]), 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        descriptor = registry.describe("ucli.capability.review-dev-tools")["capabilities"][0]
        self.assertEqual(descriptor["mesh"]["state"], "required-unqualified")
        self.assertFalse(descriptor["remote_execution_allowed"])
