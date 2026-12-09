import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from ucli import gap_review, reference_review, registry
from ucli.cli import main


def stamp(delta=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def identities():
    return {
        "github:GoreeCloud/example#1": {"kind": "github-pr", "repository": "GoreeCloud/example", "number": 1},
        "github:GoreeCloud/example#2": {"kind": "github-issue", "repository": "GoreeCloud/example", "number": 2},
        "commit:GoreeCloud/example@" + "a"*40: {"kind": "github-commit", "repository": "GoreeCloud/example", "sha": "a"*40},
        "vikunja:3": {"kind": "vikunja-task", "task_id": 3, "project_id": 4},
        "plane:EXAMPLE-5": {"kind": "plane-item", "project_identifier": "EXAMPLE", "sequence_id": 5,
                            "project_id": "11111111-1111-1111-1111-111111111111",
                            "item_id": "22222222-2222-2222-2222-222222222222"},
    }


def record(refs):
    return {"gap_id": "GC-FIXTURE-1", "owner": "Private fixture owner", "requirement": "Fixture capability",
            "impact": "Fixture impact", "evidence": ["Fixture observation"], "acceptance": ["Fixture check"],
            "dependencies": [], "status": "in-progress", "work_refs": list(refs), "blocker": None,
            "fallback": None, "completion_evidence": [], "mips": dict.fromkeys(gap_review.MIPS, "pending")}


class ReferenceReviewTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.ids = identities()
        self.gap = {"schema_version": 1, "gaps": [record(self.ids)]}
        self.entries = [{"reference": ref, "identity": ident.copy()} for ref, ident in self.ids.items()]
        self.observations = [{"reference": ref, "outcome": "found", "identity": ident.copy(),
                              "observed_at": stamp()} for ref, ident in self.ids.items()]

    def write(self, name, model):
        data = json.dumps(model).encode()
        p = self.root / name
        p.write_bytes(data)
        return str(p), hashlib.sha256(data).hexdigest()

    def args(self, scope_changes=None, receipt_changes=None):
        g = self.write("private-gap.json", self.gap)
        scope = {"schema_version": 1, "gap_sha256": g[1], "entries": self.entries}
        scope.update(scope_changes or {})
        s = self.write("private-scope.json", scope)
        receipts = {"schema_version": 1, "gap_sha256": g[1], "scope_sha256": s[1],
                    "observations": self.observations}
        receipts.update(receipt_changes or {})
        r = self.write("private-receipts.json", receipts)
        return g + s + r

    def check(self, **kwargs):
        return reference_review.review(*self.args(**kwargs))

    def test_all_reference_types_match_without_authentication_claim(self):
        result = self.check()
        self.assertTrue(result["ok"])
        self.assertEqual(result["counts"]["identity-match"], 5)
        for field in ("provider_authenticated", "claims_verified", "remote_execution_allowed", "production_authorized"):
            self.assertFalse(result[field])
        self.assertNotIn("GoreeCloud", json.dumps(result))
        self.assertNotIn("Private fixture", json.dumps(result))

    def test_shared_exact_reference_deduplicated(self):
        row = record(self.ids)
        row.update(gap_id="GC-FIXTURE-2", requirement="Other fixture requirement")
        self.gap["gaps"].append(row)
        self.assertEqual(self.check()["reference_count"], 5)

    def test_scope_binding_and_receipt_binding(self):
        for kwargs in ({"scope_changes": {"gap_sha256": "0"*64}},
                       {"receipt_changes": {"scope_sha256": "0"*64}},
                       {"receipt_changes": {"gap_sha256": "0"*64}}):
            with self.assertRaises(ValueError):
                self.check(**kwargs)

    def test_digest_mismatch(self):
        args = list(self.args())
        for index in (1, 3, 5):
            altered = args.copy()
            altered[index] = "0"*64
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                reference_review.review(*altered)

    def test_scope_must_cover_exact_refs(self):
        self.entries.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_scope_identity_must_match_reference(self):
        self.entries[0]["identity"]["number"] = 2
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_project_or_provider_identity_does_not_match(self):
        self.observations[3]["identity"]["project_id"] = 9
        self.observations[4]["identity"]["item_id"] = "33333333-3333-3333-3333-333333333333"
        self.observations[0]["identity"]["kind"] = "github-issue"
        result = self.check()
        self.assertFalse(result["ok"])
        self.assertEqual(result["counts"]["identity-mismatch"], 3)

    def test_reported_failure_is_not_inferred_absence(self):
        for index, outcome in enumerate(("denied", "unavailable", "not-found", "ambiguous")):
            self.observations[index].update(outcome=outcome, identity=None)
        result = self.check()
        for outcome in ("denied", "unavailable", "not-found", "ambiguous"):
            self.assertEqual(result["counts"]["reported-" + outcome], 1)
        self.assertFalse(result["ok"])

    def test_missing_observation_never_implies_not_found(self):
        self.observations.pop()
        result = self.check()
        self.assertEqual(result["counts"]["missing-observation"], 1)
        self.assertEqual(result["counts"]["reported-not-found"], 0)
        self.assertFalse(result["ok"])

    def test_stale_and_future_observations(self):
        self.observations[0]["observed_at"] = stamp(-86401)
        self.observations[1]["observed_at"] = stamp(120)
        result = self.check()
        self.assertEqual(result["counts"]["stale-observation"], 1)
        self.assertEqual(result["counts"]["future-observation"], 1)

    def test_invalid_date_and_leap_second(self):
        for value in ("2026-02-30T12:00:00Z", "2026-12-08T12:00:60Z", "2026-12-08T12:00:00+00:00"):
            self.observations[0]["observed_at"] = value
            with self.assertRaisesRegex(ValueError, "timestamp"):
                self.check()

    def test_duplicate_and_unknown_observation(self):
        first = self.observations[0].copy()
        self.observations[1] = first
        with self.assertRaises(ValueError):
            self.check()
        self.observations[1] = dict(first, reference="github:GoreeCloud/other#1")
        with self.assertRaises(ValueError):
            self.check()

    def test_unknown_fields_and_invalid_types(self):
        original = self.observations[0]
        for bad in (dict(original, token="PRIVATE"), dict(original, outcome=[]),
                    dict(original, reference=[]), dict(original, identity={"kind": []}),
                    dict(original, identity={"kind": "github-pr", "repository": "GoreeCloud/example", "number": True}),
                    dict(original, outcome="denied")):
            self.observations[0] = bad
            with self.assertRaises(ValueError):
                self.check()
        self.observations[0] = original
        self.entries[0]["identity"]["repository"] = "GoreeCloud/.."
        with self.assertRaises(ValueError):
            self.check()

    def test_ambiguous_reference_spelling_and_empty_records(self):
        self.gap["gaps"].append(dict(record(["github:GoreeCloud/EXAMPLE#1"]),
                                    gap_id="GC-FIXTURE-2", requirement="Another fixture"))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.check()
        self.gap["gaps"] = []
        with self.assertRaisesRegex(ValueError, "reference count"):
            self.check()

    def test_reference_limit_and_invalid_gap(self):
        self.gap["gaps"] = [dict(record(["vikunja:"+str(i*8+j+1) for j in range(8)]),
                                 gap_id="GC-"+str(i), requirement="Requirement "+str(i)) for i in range(9)]
        with self.assertRaisesRegex(ValueError, "reference count"):
            self.check()
        self.gap["gaps"] = [record([])]
        with self.assertRaisesRegex(ValueError, "structural"):
            self.check()

    def test_cli_read_only_no_network_process_or_private_values(self):
        self.observations[0].update(outcome="denied", identity=None)
        args = self.args()
        before = [Path(args[i]).read_bytes() for i in (0, 2, 4)]
        out, err = io.StringIO(), io.StringIO()
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.run", side_effect=AssertionError("process")), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["capability", "review-references", *args]), 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("GoreeCloud", out.getvalue())
        self.assertNotIn(str(self.root), out.getvalue())
        self.assertEqual([Path(args[i]).read_bytes() for i in (0, 2, 4)], before)

    def test_cli_success_and_registry_unqualified(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(["capability", "review-references", *self.args()]), 0)
        self.assertTrue(json.loads(out.getvalue())["ok"])
        row = registry.describe("ucli.capability.review-references")["capabilities"][0]
        self.assertEqual(row["mesh"]["state"], "required-unqualified")
        self.assertFalse(row["mesh"]["production_authorized"])
        self.assertFalse(row["remote_execution_allowed"])


if __name__ == "__main__":
    unittest.main()
