import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ucli import incident_lineage as lineage, incident_observation, incident_extension, incident
from ucli.cli import main
from test_incident import sample


@unittest.skipUnless(sys.platform == "linux", "Linux private lineage")
class LineageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.manifest = self.root / "manifest.json"
        self.model = sample()
        self.paths = [self.root / f"version-{i}.json" for i in range(1, 6)]
        for i, path in enumerate(self.paths, 1):
            self.write(path, {**self.model, "events": self.model["events"][:i]})

    def write(self, path, model):
        path.write_text(json.dumps(model), encoding="utf-8")
        path.chmod(0o600)

    def inventory(self, paths=None):
        return {"schema_version": 1, "snapshots": [
            {"name": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
            for path in (self.paths if paths is None else paths)]}

    def anchor(self, model=None):
        self.write(self.manifest, self.inventory() if model is None else model)
        return hashlib.sha256(self.manifest.read_bytes()).hexdigest()

    def test_valid_chain_read_only(self):
        anchor = self.anchor()
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        self.assertEqual(lineage.verify(self.manifest, anchor), {"schema_version": 1, "ok": True, "status": "verified"})
        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir()}, before)

    def test_changed_manifest_refused_even_if_valid(self):
        anchor = self.anchor()
        self.anchor(self.inventory(self.paths[:-1]))
        self.assertEqual(lineage.verify(self.manifest, anchor)["status"], "anchor-mismatch")

    def test_changed_snapshot_bytes_refused(self):
        anchor = self.anchor()
        self.paths[-1].write_bytes(self.paths[-1].read_bytes() + b" ")
        self.assertEqual(lineage.verify(self.manifest, anchor)["status"], "snapshot-mismatch")

    def test_forged_metadata_with_recomputed_anchor(self):
        model = self.model.copy()
        model["host"] = "different"
        self.write(self.paths[-1], model)
        self.assertEqual(lineage.verify(self.manifest, self.anchor())["status"], "lineage-mismatch")

    def test_fork_with_recomputed_anchor(self):
        model = json.loads(self.paths[3].read_text())
        model["events"][1]["detail"] = "different cause"
        self.write(self.paths[3], model)
        self.assertEqual(lineage.verify(self.manifest, self.anchor())["status"], "lineage-mismatch")

    def test_gap_and_noninitial_record(self):
        for paths in (self.paths[1:], [self.paths[0], self.paths[2]]):
            self.assertEqual(lineage.verify(self.manifest, self.anchor(self.inventory(paths)))["status"], "lineage-mismatch")

    def test_invalid_schema_and_path_refused(self):
        for name in ("../version-1.json", "/version-1.json", "nested/file.json", "a..b.json", "manifest.json", "VERSION-1.json"):
            spec = self.inventory()
            spec["snapshots"][-1]["name"] = name
            self.assertEqual(lineage.verify(self.manifest, self.anchor(spec))["status"], "refused")
        spec = self.inventory()
        spec["snapshots"] *= 14
        self.assertEqual(lineage.verify(self.manifest, self.anchor(spec))["status"], "refused")

    def test_missing_nonprivate_and_symlink_refusal(self):
        anchor = self.anchor()
        path = self.paths[-1]
        path.chmod(0o644)
        self.assertFalse(lineage.verify(self.manifest, anchor)["ok"])
        path.chmod(0o600)
        moved = self.root / "moved.json"
        path.rename(moved)
        self.assertFalse(lineage.verify(self.manifest, anchor)["ok"])
        path.symlink_to(moved)
        self.assertFalse(lineage.verify(self.manifest, anchor)["ok"])

    def test_duplicate_manifest_keys_refused(self):
        self.manifest.write_text('{"schema_version":1,"schema_version":1,"snapshots":[]}')
        self.manifest.chmod(0o600)
        self.assertFalse(lineage.verify(self.manifest, hashlib.sha256(self.manifest.read_bytes()).hexdigest())["ok"])

    def test_cli_no_private_output_or_execution(self):
        anchor = self.anchor()
        for digest, expected in ((anchor, 0), ("0" * 64, 1), ("private value", 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    patch("subprocess.run", side_effect=AssertionError("execution")), \
                    patch("socket.socket", side_effect=AssertionError("network")):
                self.assertEqual(main(["incident", "verify-lineage", str(self.manifest), digest]), expected)
            self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
            self.assertNotIn(anchor, out.getvalue() + err.getvalue())
            self.assertNotIn("EXAMPLE-01", out.getvalue() + err.getvalue())

    def test_actual_observation_fix_retest_and_lineage(self):
        # Disposable synthetic input, genuine failed and passing checks.
        operand = self.root / "input.txt"
        operand.write_text("invalid")
        result = incident_observation.observe(self.root, "ucli.text.json-check", operand, True)
        self.assertEqual(result["status"], "failure-recorded")
        prior = self.root / (result["reference"] + ".json")
        chain = [prior]
        timestamp = json.loads(prior.read_text())["events"][0]["at"]
        event_file = self.root / "event.json"
        for index, event in enumerate(self.model["events"][1:], 2):
            if event["kind"] == "remediation":
                operand.write_text("{}")
            if event["kind"] == "validation":
                self.assertEqual(incident_observation.observe(self.root, "ucli.text.json-check", operand, True)["status"], "check-passed")
            self.write(event_file, {**event, "at": timestamp})
            dest = self.root / f"observed-version-{index}.json"
            self.assertEqual(incident_extension.extend(prior, event_file, dest, True)["status"], "retained")
            chain.append(dest)
            prior = dest
        self.assertEqual(incident.validate(prior)["recorded_status"], "fixed-and-verified")
        self.assertTrue(lineage.verify(self.manifest, self.anchor(self.inventory(chain)))["ok"])


class LineagePlatform(unittest.TestCase):
    def test_unsupported(self):
        with patch("ucli.incident_lineage.sys.platform", "win32"):
            self.assertEqual(lineage.verify("unused", "0" * 64)["status"], "unsupported-platform")
