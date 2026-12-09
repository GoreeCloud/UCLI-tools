import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ucli import gap_review
from ucli.cli import main


def record():
    return {
        "gap_id": "GC-SYNTHETIC-01",
        "owner": "Synthetic product",
        "requirement": "Synthetic required feature",
        "impact": "Synthetic workflow unavailable",
        "evidence": ["Fixture observation"],
        "acceptance": ["Fixture acceptance check"],
        "dependencies": [],
        "status": "in-progress",
        "work_refs": ["github:GoreeCloud/example#1"],
        "blocker": None,
        "fallback": {"tier": "self-hosted-open-source", "reason": "Fixture continuity",
                     "review_trigger": "Fixture acceptance"},
        "completion_evidence": [],
        "mips": dict.fromkeys(gap_review.MIPS, "pending"),
    }


class GapReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "private-fixture.json"

    def raw(self, data):
        self.path.write_bytes(data)
        return hashlib.sha256(data).hexdigest()

    def model(self, records):
        return self.raw(json.dumps({"schema_version": 1, "gaps": records}).encode())

    def review(self, records):
        return gap_review.review(self.path, self.model(records))

    def codes(self, result):
        return {code for item in result["findings"] for code in item["codes"]}

    def test_tracked_gap_is_structurally_ok_not_complete(self):
        result = self.review([record()])
        self.assertTrue(result["ok"])
        self.assertEqual(result["claimed_status_counts"]["in-progress"], 1)
        for flag in ("claims_verified", "remote_execution_allowed", "production_authorized"):
            self.assertFalse(result[flag])
        self.assertNotIn("Synthetic", json.dumps(result))

    def test_empty_is_not_a_coverage_claim(self):
        result = self.review([])
        self.assertTrue(result["ok"])
        self.assertEqual(result["record_count"], 0)
        self.assertFalse(result["claims_verified"])

    def test_untracked_and_blocker_missing(self):
        row = record()
        row.update(status="blocked", work_refs=[])
        self.assertEqual(self.codes(self.review([row])),
                         {"remediation-untracked", "blocker-missing"})

    def test_blocked_record_can_be_documented_without_faking_work(self):
        row = record()
        row.update(status="blocked", work_refs=[], blocker="Guarded write unavailable")
        self.assertEqual(self.codes(self.review([row])), {"remediation-untracked"})

    def test_verified_status_requires_evidence_and_mips_review(self):
        row = record()
        row.update(status="verified", blocker="Still blocked")
        self.assertEqual(self.codes(self.review([row])),
                         {"completion-evidence-missing", "unresolved-blocker", "mips-review-pending"})
        row.update(blocker=None, completion_evidence=["Fixture test receipt"],
                   mips=dict.fromkeys(gap_review.MIPS, "evidence-recorded"))
        result = self.review([row])
        self.assertTrue(result["ok"])
        self.assertFalse(result["claims_verified"])

    def test_duplicate_id_and_requirement(self):
        one, two = record(), record()
        two["owner"] = one["owner"].upper()
        self.assertEqual(self.codes(self.review([one, two])),
                         {"duplicate-gap-id", "duplicate-owner-requirement"})

    def test_all_reference_kinds(self):
        row = record()
        row["work_refs"] = ["github:GoreeCloud/example#2",
                            "commit:GoreeCloud/example@" + "a" * 40,
                            "vikunja:3", "plane:INFRA-4"]
        self.assertTrue(self.review([row])["ok"])

    def test_invalid_refs_duplicate_refs_and_fallback(self):
        for refs in (["https://example.invalid/private"], ["vikunja:0"],
                     ["github:GoreeCloud/example#2", "github:GoreeCloud/EXAMPLE#2"]):
            row = record()
            row["work_refs"] = refs
            row["fallback"]["review_trigger"] = ""
            self.assertEqual(self.codes(self.review([row])),
                             {"invalid-work-refs", "invalid-fallback"})

    def test_closed_schema_and_mips(self):
        row = record()
        row["unknown"] = "private-value"
        self.assertEqual(self.codes(self.review([row])), {"invalid-record-fields"})
        row = record()
        del row["mips"]["open-sync"]
        self.assertEqual(self.codes(self.review([row])), {"invalid-mips"})

    def test_invalid_text_types_and_bounds(self):
        for value in (None, [], " ", "x" * 513, "unsafe\u202e", "line\nbreak"):
            row = record()
            row["owner"] = value
            self.assertEqual(self.codes(self.review([row])), {"invalid-owner"})
        row = record()
        row["acceptance"] = []
        self.assertEqual(self.codes(self.review([row])), {"invalid-acceptance"})

    def test_non_string_enum_values_rejected(self):
        row = record()
        row["status"] = {}
        row["mips"]["ui"] = []
        row["fallback"]["tier"] = {}
        self.assertEqual(self.codes(self.review([row])),
                         {"invalid-status", "invalid-mips", "invalid-fallback"})

    def test_bad_digest_and_oversize(self):
        sha = self.model([record()])
        self.assertTrue(gap_review.review(self.path, sha)["ok"])
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            gap_review.review(self.path, "0" * 64)
        with self.assertRaisesRegex(ValueError, "lowercase"):
            gap_review.review(self.path, "PRIVATE-INVALID-DIGEST")
        sha = self.raw(b" " * (gap_review.MAX_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "oversized"):
            gap_review.review(self.path, sha)

    def test_record_limit_and_malformed_json(self):
        for raw in (b'{"schema_version":true,"gaps":[]}',
                    b'{"schema_version":1,"gaps":[],"gaps":[]}',
                    b'{"schema_version":1,"gaps":[NaN]}',
                    b'\xff', b'[' * 2000 + b']' * 2000,
                    json.dumps({"schema_version": 1, "gaps": [None] * 129}).encode()):
            with self.assertRaises(ValueError):
                gap_review.review(self.path, self.raw(raw))

    def test_file_symlink_denied_where_available(self):
        sha = self.model([record()])
        link = self.path.with_name("alias")
        try:
            link.symlink_to(self.path)
        except (OSError, NotImplementedError):
            # Directory rejection is portable; Windows may deny symlink creation.
            link = self.path.parent
        with self.assertRaisesRegex(ValueError, "unsafe"):
            gap_review.review(link, sha)

    def test_cli_no_network_process_write_or_content_echo(self):
        row = record()
        row["work_refs"] = []
        sha = self.model([row])
        before = self.path.read_bytes()
        out, err = io.StringIO(), io.StringIO()
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.run", side_effect=AssertionError("process")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["capability", "review-gaps", str(self.path), sha]), 1)
        self.assertEqual(json.loads(out.getvalue())["findings"],
                         [{"record": 1, "codes": ["remediation-untracked"]}])
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertNotIn(str(self.path), out.getvalue())
        self.assertNotIn(row["gap_id"], out.getvalue())
        self.assertNotIn(row["owner"], out.getvalue())

    def test_cli_success_and_sanitized_parse_error(self):
        sha = self.model([record()])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["capability", "review-gaps", str(self.path), sha]), 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])
        sha = self.raw(b'{"PRIVATE-SENTINEL":')
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["capability", "review-gaps", str(self.path), sha]), 1)
        self.assertNotIn("PRIVATE-SENTINEL", err.getvalue())
        self.assertNotIn(str(self.path), err.getvalue())
