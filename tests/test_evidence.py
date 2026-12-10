import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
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
        self.path.write_text(" " * (evidence.MAX_BYTES + 1), encoding="utf-8")
        with self.assertRaises(ValueError):
            evidence.check(str(self.path), SHA, "unit")

    def test_cli_exit(self):
        self.write(fixture())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["text", "evidence-check", str(self.path), SHA, "unit"]), 0)
        self.assertFalse(json.loads(out.getvalue())["release_authorized"])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["text", "evidence-check", str(self.path), SHA, "missing"]), 1)


    def test_pure_bytes_and_text_contract(self):
        raw = json.dumps(fixture()).encode("utf-8")
        with patch.object(evidence, "regular", side_effect=AssertionError("no file access")):
            a = evidence.validate_bytes(raw, SHA, "unit,integration")
            b = evidence.validate_record(raw.decode("utf-8"), SHA, "unit,integration")
        self.assertEqual(a, b)
        self.assertFalse(a["provider_verified"])
        self.assertFalse(a["release_authorized"])

    def test_exact_byte_budget(self):
        raw = json.dumps(fixture()).encode("utf-8")
        padded = raw + b" " * (evidence.MAX_BYTES - len(raw))
        self.assertTrue(evidence.validate_bytes(padded, SHA, "unit")["record_valid"])
        self.path.write_bytes(padded)
        self.assertTrue(evidence.check(str(self.path), SHA, "unit")["record_valid"])
        for data in (padded + b" ", b"\xff", bytearray(raw), "not bytes"):
            with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
                evidence.validate_bytes(data, SHA, "unit")

    def test_multibyte_budget_before_parse(self):
        text = "\u00e9" * (evidence.MAX_BYTES // 2 + 1)
        self.assertLess(len(text), evidence.MAX_BYTES)
        with patch.object(evidence.json, "loads", side_effect=AssertionError("must reject before parse")):
            with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
                evidence.validate_record(text, SHA, "unit")
        with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
            evidence.validate_record("\ud800", SHA, "unit")

    def test_oversized_file_rejected_before_open(self):
        self.path.write_bytes(b" " * (evidence.MAX_BYTES + 1))
        with patch.object(evidence, "open_regular", side_effect=AssertionError("must not open")):
            with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
                evidence.check(str(self.path), SHA, "unit")

    def test_invalid_policy_rejected_before_file_inspection(self):
        with patch.object(evidence, "regular", side_effect=AssertionError("must not inspect")):
            for head, names in (("bad", "unit"), (SHA, "unit,unit"), (SHA, None)):
                with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
                    evidence.check(str(self.path), head, names)

    def test_changed_file_during_read_refused(self):
        self.write(fixture())
        size = self.path.stat().st_size
        # Mock only the evidence module's metadata lookup, not open_regular's
        # identity validation in the shared files module.
        first = SimpleNamespace(st_size=size, st_mtime_ns=100)
        second = SimpleNamespace(st_size=size, st_mtime_ns=101)
        with patch("ucli.evidence.open_regular", wraps=evidence.open_regular) as opened:
            with patch("ucli.evidence.os.fstat", side_effect=[self.path.stat(), first, second]):
                with self.assertRaisesRegex(ValueError, "invalid, incomplete"):
                    evidence.check(str(self.path), SHA, "unit")
            self.assertEqual(opened.call_count, 1)

    def test_private_path_and_malformed_utf8_redacted(self):
        absent = str(Path(self.temp.name) / "synthetic-private-filename")
        self.path.write_bytes(b"\xff")
        for path in (absent, str(self.path)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(main(["text", "evidence-check", path, SHA, "unit"]), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("invalid, incomplete", err.getvalue())
            self.assertNotIn(path, err.getvalue())
            self.assertNotIn("codec", err.getvalue())
