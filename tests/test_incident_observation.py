import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import incident, incident_observation as obs
from ucli.cli import main


@unittest.skipUnless(sys.platform == "linux", "Linux-only observation")
class ObservationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.input = self.root / "PRIVATE-FIXTURE"
        self.input.write_text("invalid JSON private value")
        self.receipts = self.root / "receipts"
        self.receipts.mkdir(mode=0o700)

    def observe(self, op="ucli.text.json-check", apply=True):
        return obs.observe(self.receipts, op, self.input, apply)

    def test_preview_never_runs_check(self):
        with patch.dict(obs.OPERATIONS, {"ucli.text.json-check": (lambda _: self.fail("executed"), "text json-check")}):
            self.assertEqual(self.observe(apply=False)["status"], "preview")
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_success_no_receipt(self):
        self.input.write_text("{}")
        self.assertEqual(self.observe(), {"schema_version": 1, "ok": True, "status": "check-passed", "check_exit": 0})
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_failure_record_is_private_and_valid(self):
        r = self.observe()
        self.assertEqual(r["status"], "failure-recorded")
        self.assertEqual(r["check_exit"], 1)
        receipt = self.receipts / (r["reference"] + ".json")
        raw = receipt.read_text()
        self.assertNotIn(str(self.input), raw)
        self.assertNotIn("PRIVATE-FIXTURE", raw)
        self.assertNotIn("invalid JSON private value", raw)
        self.assertEqual(stat.S_IMODE(receipt.stat().st_mode), 0o600)
        self.assertEqual(receipt.stat().st_nlink, 1)
        self.assertEqual(incident.validate(receipt)["recorded_status"], "open")
        self.assertEqual(json.loads(raw)["events"][0]["exit_code"], 1)

    def test_missing_operand_recorded_without_path(self):
        self.input.unlink()
        r = self.observe("ucli.file.hash")
        self.assertEqual(r["status"], "failure-recorded")
        self.assertNotIn("PRIVATE-FIXTURE", next(self.receipts.iterdir()).read_text())

    def test_unknown_or_mutating_operation_denied(self):
        for op in ("private string", "ucli.file.copy", "ucli.incident.retain", "ucli.adm.status"):
            self.assertEqual(self.observe(op)["status"], "unsupported-operation")
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_private_directory_required_before_operation(self):
        self.receipts.chmod(0o755)
        with patch.dict(obs.OPERATIONS, {"ucli.text.json-check": (lambda _: self.fail("executed"), "text json-check")}):
            self.assertEqual(self.observe()["status"], "refused")

    def test_quota_refuses_before_execution(self):
        (self.receipts / "existing").touch()
        with patch("ucli.incident_observation.MAX_RECEIPTS", 1), patch.dict(
            obs.OPERATIONS, {"ucli.text.json-check": (lambda _: self.fail("executed"), "text json-check")}
        ):
            self.assertEqual(self.observe()["status"], "directory-budget")

    def test_publication_failure_preserves_check_failure(self):
        with patch("ucli.incident_retention.os.fsync", side_effect=OSError("private")):
            r = self.observe()
        self.assertEqual(r["status"], "failure-not-recorded")
        self.assertEqual(r["check_exit"], 1)
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_uncertain_publication_is_not_retried(self):
        with patch("ucli.incident_retention.os.fsync", side_effect=[None, OSError("private")]):
            r = self.observe()
        self.assertEqual(r["status"], "failure-recording-uncertain")
        self.assertEqual(len(list(self.receipts.iterdir())), 1)
        self.assertTrue(incident.validate(self.receipts / (r["reference"] + ".json"))["valid"])

    def test_collision_no_overwrite(self):
        reference = "UCLI-OBS-" + "A" * 32
        target = self.receipts / (reference + ".json")
        target.write_text("existing")
        with patch("ucli.incident_observation.secrets.token_hex", return_value="a" * 32):
            self.assertEqual(self.observe()["status"], "failure-not-recorded")
        self.assertEqual(target.read_text(), "existing")

    def test_cli_output_exit_and_no_network_or_subprocess(self):
        for flags, expected in (([], 0), (["--apply"], 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    patch("subprocess.run", side_effect=AssertionError("execution")), \
                    patch("socket.socket", side_effect=AssertionError("network")):
                rc = main(["incident", "observe", str(self.receipts), "ucli.text.json-check", str(self.input), *flags])
            self.assertEqual(rc, expected)
            self.assertNotIn(str(self.input), out.getvalue() + err.getvalue())
            self.assertEqual(json.loads(out.getvalue())["ok"], expected == 0)


class ObservationPlatform(unittest.TestCase):
    def test_unsupported_platform(self):
        with patch("ucli.incident_observation.sys.platform", "win32"):
            self.assertEqual(obs.observe("unused", "ucli.file.hash", "unused", True)["status"], "unsupported-platform")
