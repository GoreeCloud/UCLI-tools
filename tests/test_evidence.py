import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from ucli import evidence
from ucli.cli import main

SHA = "a" * 40
OTHER = "b" * 40

def fixture():
    return {"schema_version": 1, "source_sha": SHA, "checks": [
        {"name": "unit", "source_sha": SHA, "status": "success", "run_id": "123"},
        {"name": "integration", "source_sha": SHA, "status": "success", "run_id": "124"}]}

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "record.json"

    def write(self, obj):
        self.path.write_text(json.dumps(obj), encoding="utf-8")

    def test_success_is_not_attestation(self):
        self.write(fixture())
        r = evidence.check(str(self.path), SHA, "unit,integration")
        self.assertEqual(r["required_checks_successful"], 2)
        self.assertFalse(r["provider_verified"])
        self.assertFalse(r["release_authorized"])

    def test_reject_bad_check_states(self):
        for status in ("failure", "skipped", "cancelled", "pending", "neutral", "timed_out", "unknown", []):
            with self.subTest(status=status):
                x = fixture()
                x["checks"][0]["status"] = status
                self.write(x)
                with self.assertRaises(ValueError):
                    evidence.check(str(self.path), SHA, "unit")

    def test_reject_missing_and_duplicate_required(self):
        self.write(fixture())
        for names in ("absent", "unit,unit", "", "unit,"):
            with self.subTest(names=names), self.assertRaises(ValueError):
                evidence.check(str(self.path), SHA, names)

    def test_reject_stale_source(self):
        x = fixture()
        x["checks"][1]["source_sha"] = OTHER
        self.write(x)
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit,integration")
        self.write(fixture())
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), OTHER, "unit")

    def test_reject_duplicate_rows(self):
        x = fixture()
        x["checks"].append(x["checks"][0])
        self.write(x)
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")

    def test_reject_duplicate_keys(self):
        self.path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")

    def test_reject_bad_schema(self):
        for value in (True, 2, "1"):
            x = fixture()
            x["schema_version"] = value
            self.write(x)
            with self.assertRaises(ValueError):
                evidence.check(str(self.path), SHA, "unit")

    def test_reject_unknown_field_and_invalid_run_id(self):
        x = fixture()
        x["checks"][0]["run_id"] = "0"
        self.write(x)
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")
        x = fixture()
        x["secret"] = "fixture-only"
        self.write(x)
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")

    def test_reject_oversized(self):
        self.path.write_text(" " * (evidence.MAX_CHARS + 1), encoding="utf-8")
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")

    def test_cli_exit(self):
        self.write(fixture())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["text", "evidence-check", str(self.path), SHA, "unit"]), 0)
        self.assertFalse(json.loads(out.getvalue())["release_authorized"])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["text", "evidence-check", str(self.path), SHA, "missing"]), 1)
