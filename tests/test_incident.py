import contextlib
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import incident
from ucli.cli import main


def sample():
    at = "2026-12-06T12:00:00Z"
    return {
        "schema_version": 1, "reference": "EXAMPLE-01",
        "tool": "example", "version": "1", "host": "example-host", "context": "synthetic only",
        "events": [
            dict(at=at, kind="observed", command="example --check", expected="exit 0",
                 actual="exit 1", exit_code=1, impact="test", risk="read-only"),
            dict(at=at, kind="diagnosis", detail="synthetic cause", confidence="confirmed", evidence="fixture"),
            dict(at=at, kind="remediation", detail="synthetic fix", mode="fix", rollback="restore fixture"),
            dict(at=at, kind="validation", original_operation="pass", regression="pass", evidence="fixture"),
            dict(at=at, kind="resolution", status="fixed-and-verified", detail="synthetic outcome",
                 prevention="regression test", follow_up="none for fixture"),
        ],
    }


class IncidentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "private-record.json"

    def validate(self, model):
        self.path.write_text(json.dumps(model), encoding="utf-8")
        return incident.validate(self.path)

    def test_success(self):
        self.assertEqual(self.validate(sample()), {
            "schema_version": 1, "valid": True, "recorded_status": "fixed-and-verified", "events_checked": 5})

    def test_open_and_investigating(self):
        for n, status in ((1, "open"), (2, "investigating"), (4, "investigating")):
            d = sample(); d["events"] = d["events"][:n]
            self.assertEqual(self.validate(d)["recorded_status"], status)

    def test_workaround_and_blocked(self):
        d = sample(); d["events"][1]["confidence"] = "hypothesis"
        d["events"][2]["mode"] = "workaround"
        d["events"][-1]["status"] = "workaround-validated"
        self.assertEqual(self.validate(d)["recorded_status"], "workaround-validated")
        d["events"] = [d["events"][0], d["events"][-1]]
        d["events"][-1]["status"] = "blocked"
        self.assertEqual(self.validate(d)["recorded_status"], "blocked")

    def test_reject_missing_observation_diagnosis_and_validation(self):
        for i in (0, 1, 3):
            d = sample(); del d["events"][i]
            self.assertFalse(self.validate(d)["valid"])

    def test_no_fix_from_hypothesis_or_failed_validation(self):
        for i, key, value in ((1, "confidence", "hypothesis"), (3, "original_operation", "fail"),
                              (3, "regression", "fail"), (2, "mode", "workaround")):
            d = sample(); d["events"][i][key] = value
            self.assertFalse(self.validate(d)["valid"])

    def test_later_failure_invalidates_prior_pass(self):
        d = sample()
        failure = copy.deepcopy(d["events"][3]); failure["original_operation"] = "fail"
        d["events"].insert(4, failure)
        self.assertFalse(self.validate(d)["valid"])

    def test_repair_requires_fresh_validation(self):
        d = sample()
        d["events"][4:4] = copy.deepcopy(d["events"][1:3])
        self.assertFalse(self.validate(d)["valid"])

    def test_time_order_and_invalid_offsets(self):
        for value in ("2026-12-06T11:59:59Z", "2026-12-06T12:00:00", "2026-12-06T12:00:00+00:60",
                      "2026-12-06T12:00:00-00:00"):
            d = sample(); d["events"][1]["at"] = value
            self.assertFalse(self.validate(d)["valid"])
        d = sample(); d["events"][1]["at"] = "2026-12-06T07:00:00-05:00"
        self.assertTrue(self.validate(d)["valid"])

    def test_closed_schema_and_types(self):
        for mutate in (
            lambda d: d.update(schema_version=True),
            lambda d: d.update(extra="private"),
            lambda d: d["events"][0].update(exit_code=True),
            lambda d: d["events"][0].update(risk=[]),
            lambda d: d["events"][0].update(command="\x00"),
            lambda d: d["events"][0].update(command="\ud800"),
            lambda d: d["events"][-1].update(follow_up=" "),
            lambda d: d["events"].append(d["events"][0]),
        ):
            d = sample(); mutate(d)
            self.assertFalse(self.validate(d)["valid"])

    def test_bounds_and_duplicate_keys(self):
        self.path.write_bytes(b" " * (incident.MAX_BYTES + 1))
        self.assertFalse(incident.validate(self.path)["valid"])
        self.path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        self.assertFalse(incident.validate(self.path)["valid"])
        d = sample(); d["events"] *= 20
        self.assertFalse(self.validate(d)["valid"])

    def test_links_and_missing_file(self):
        self.assertFalse(incident.validate(self.path)["valid"])
        self.validate(sample())
        link = self.root / "link"
        try:
            link.symlink_to(self.path)
        except (OSError, NotImplementedError):
            self.skipTest("symlink unavailable")
        self.assertFalse(incident.validate(link)["valid"])

    def test_cli_output_never_echoes_contents_or_executes(self):
        d = sample(); d["events"][0]["command"] = "PRIVATE_FIXTURE_NOT_FOR_OUTPUT"
        for valid in (True, False):
            if not valid: d["events"][0]["risk"] = "PRIVATE_FIXTURE_NOT_FOR_OUTPUT"
            self.path.write_text(json.dumps(d), encoding="utf-8")
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    patch("subprocess.run", side_effect=AssertionError("execution")), \
                    patch("socket.socket", side_effect=AssertionError("network")):
                self.assertEqual(main(["incident", "validate", str(self.path)]), 0 if valid else 1)
            self.assertNotIn("PRIVATE_FIXTURE_NOT_FOR_OUTPUT", out.getvalue() + err.getvalue())
            self.assertNotIn(str(self.path), out.getvalue() + err.getvalue())
            self.assertEqual(json.loads(out.getvalue())["valid"], valid)
