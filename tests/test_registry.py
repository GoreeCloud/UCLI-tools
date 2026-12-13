import argparse
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from ucli import registry
from ucli.cli import main, parser

class CapabilityRegistryTests(unittest.TestCase):
    def test_parser_coverage_and_arguments(self):
        root = next(a for a in parser()._actions if isinstance(a, argparse._SubParsersAction))
        expected = {}
        for group, sub in root.choices.items():
            nested = [a for a in sub._actions if isinstance(a, argparse._SubParsersAction)]
            if not nested:
                expected[(group,)] = ()
                continue
            for name, leaf in nested[0].choices.items():
                expected[(group, name)] = tuple(leaf.get_default("params")) + (
                    ("--apply",) if leaf.get_default("mutates") else ()
                )
        actual = {item.command: item.arguments for item in registry.CAPABILITIES}
        self.assertEqual(len(actual), len(registry.CAPABILITIES))
        self.assertEqual(actual, expected)

    def test_unique_ids_and_closed_schema(self):
        rows = registry.catalog()["capabilities"]
        ids = [row["id"] for row in rows]
        self.assertEqual(ids, sorted(set(ids)))
        for row in rows:
            self.assertFalse(row["remote_execution_allowed"])
            self.assertTrue(row["mesh"]["required"])
            self.assertFalse(row["mesh"]["production_authorized"])
            self.assertEqual(set(row), {"id","command","arguments","risk","platform","scope","mesh","remote_execution_allowed"})
            self.assertIn(row["mesh"]["state"], {"required-unqualified","development-qualified"})
            self.assertEqual(bool(row["mesh"]["contract"]), row["mesh"]["state"] == "development-qualified")
            self.assertIn(row["risk"], {"local-read","local-compute","explicit-write","public-metadata","module-mixed","owner-local-network-read"})

    def test_metadata_deterministic_and_detached(self):
        first = registry.catalog()
        first["capabilities"][0]["mesh"]["production_authorized"] = True
        self.assertEqual(registry.catalog(), registry.catalog())
        self.assertFalse(registry.catalog()["capabilities"][0]["mesh"]["production_authorized"])

    def test_only_explicit_development_scopes_qualified(self):
        qualified = [row for row in registry.catalog()["capabilities"] if row["mesh"]["state"] == "development-qualified"]
        self.assertEqual({row["id"]:row["scope"] for row in qualified}, {
            "ucli.adm.status":"status-only","ucli.documentor.formats":"formats-only",
            "ucli.wiki.audit":"synthetic-status-only",
            "ucli.credential.name":"synthetic-status-only",
            "ucli.crypto.classify":"synthetic-status-only",
            "ucli.fleet.selection":"synthetic-status-only",
            "ucli.capability.review-gaps":"synthetic-status-only",
            "ucli.capability.summary":"synthetic-status-only"})
        self.assertEqual(len(registry.gaps()["capabilities"]) + len(qualified), len(registry.CAPABILITIES))

    def test_wiki_mesh_scope_cannot_imply_remote_execution(self):
        row = registry.describe("ucli.wiki.audit")["capabilities"][0]
        self.assertEqual(row["scope"], "synthetic-status-only")
        self.assertEqual(row["mesh"]["contract"], "ucli.wiki.audit")
        self.assertEqual(row["arguments"], ["root", "manifest"])
        self.assertFalse(row["remote_execution_allowed"])
        self.assertFalse(row["mesh"]["production_authorized"])

    def test_fleet_selection_mesh_scope_is_metadata_only(self):
        row = registry.describe("ucli.fleet.selection")["capabilities"][0]
        self.assertEqual(row["scope"], "synthetic-status-only")
        self.assertEqual(row["arguments"], ["workspace"])
        self.assertEqual(row["mesh"]["contract"], "ucli.fleet.selection")
        self.assertFalse(row["remote_execution_allowed"])
        self.assertFalse(row["mesh"]["production_authorized"])
        for item in registry.catalog()["capabilities"]:
            if item["id"].startswith("ucli.fleet.") and item["id"] != row["id"]:
                self.assertEqual(item["mesh"]["state"], "required-unqualified")
                self.assertFalse(item["remote_execution_allowed"])
                self.assertFalse(item["mesh"]["production_authorized"])

    def test_gap_review_mesh_scope_is_synthetic_only(self):
        row = registry.describe("ucli.capability.review-gaps")["capabilities"][0]
        self.assertEqual(row["scope"], "synthetic-status-only")
        self.assertEqual(row["risk"], "local-read")
        self.assertEqual(row["arguments"], ["path", "expected_sha256"])
        self.assertEqual(row["mesh"]["contract"], "ucli.capability.review-gaps")
        self.assertFalse(row["mesh"]["production_authorized"])
        self.assertFalse(row["remote_execution_allowed"])
        self.assertNotIn(row["id"], {item["id"] for item in registry.gaps()["capabilities"]})

    def test_write_capability_not_advertised_as_read(self):
        row = registry.describe("ucli.file.copy")["capabilities"][0]
        self.assertEqual(row["risk"], "explicit-write")
        self.assertIn("--apply", row["arguments"])

    def test_discovery_does_not_dispatch_or_probe(self):
        for args in (["capability","list"], ["capability","show","ucli.file.hash"], ["capability","gaps"]):
            out = io.StringIO()
            with patch("ucli.cli.dispatch", side_effect=AssertionError("dispatch")), patch("subprocess.run", side_effect=AssertionError("process")), patch("socket.socket", side_effect=AssertionError("network")), contextlib.redirect_stdout(out):
                self.assertEqual(main(args), 0)
            self.assertEqual(json.loads(out.getvalue())["kind"], "public-static-inventory")

    def test_unknown_id_not_echoed(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["capability","show","private-unrecognized-value"]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private-unrecognized-value",err.getvalue())

    def test_github_capabilities_remain_unqualified(self):
        for name, risk in (("doctor","local-read"),("verify","owner-local-network-read"),("verify-vault","owner-local-network-read")):
            row = registry.describe("ucli.github." + name)["capabilities"][0]
            self.assertEqual(row["risk"], risk)
            self.assertEqual(row["arguments"], [])
            self.assertEqual(row["mesh"]["state"], "required-unqualified")
            self.assertFalse(row["mesh"]["production_authorized"])
            self.assertFalse(row["remote_execution_allowed"])

    def test_github_doctor_dispatch_is_metadata_only(self):
        result = {"schema_version": 1, "github_cli_ready": False, "credential_accessed": False}
        out = io.StringIO()
        with patch("ucli.cli.github.doctor", return_value=result), patch("socket.socket", side_effect=AssertionError("network")), patch("subprocess.Popen", side_effect=AssertionError("process")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["github", "doctor"]), 0)
        self.assertEqual(json.loads(out.getvalue()), result)

    def test_github_verify_cli_sanitized_refusal(self):
        out, err = io.StringIO(), io.StringIO()
        with patch("ucli.cli.github.verify", side_effect=ValueError("Private interactive terminal required")), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["github", "verify"]), 1)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("Private interactive terminal required", err.getvalue())

    def test_summary_counts_and_boundaries(self):
        rows = registry.catalog()["capabilities"]
        result = registry.summary()
        self.assertEqual(result["registered_descriptors"], len(rows))
        self.assertEqual(result["core_command_leaves"] + result["module_entry_points"], len(rows))
        self.assertEqual(result["module_entry_points"], 2)
        for key in ("by_group", "by_risk", "by_platform", "by_mesh_state"):
            self.assertEqual(sum(result[key].values()), len(rows))
            self.assertEqual(list(result[key]), sorted(result[key]))
        self.assertEqual(result["by_mesh_state"]["required-unqualified"], len(registry.gaps()["capabilities"]))
        self.assertEqual(result["production_authorized_descriptors"], 0)
        self.assertEqual(result["remote_execution_allowed_descriptors"], 0)
        for key in ("installed_state_assessed", "module_internal_commands_counted", "release_readiness_assessed"):
            self.assertIs(result[key], False)
        self.assertEqual(result, registry.summary())

    def test_summary_is_inert_and_json_only(self):
        out, err = io.StringIO(), io.StringIO()
        with patch("ucli.cli.dispatch", side_effect=AssertionError("dispatch")), patch("subprocess.run", side_effect=AssertionError("process")), patch("socket.socket", side_effect=AssertionError("network")), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(main(["capability", "summary"]), 0)
        self.assertEqual(json.loads(out.getvalue()), registry.summary())
        self.assertEqual(err.getvalue(), "")
