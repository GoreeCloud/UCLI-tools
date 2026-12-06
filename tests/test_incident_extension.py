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

from ucli import incident, incident_extension as extension
from ucli.cli import main
from test_incident import sample


@unittest.skipUnless(sys.platform == "linux", "Linux private extension")
class ExtensionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prior = self.root / "prior.json"
        self.event = self.root / "event.json"
        self.dest = self.root / "next.json"
        self.model = sample()
        self.write(self.prior, {**self.model, "events": self.model["events"][:1]})
        self.write(self.event, self.model["events"][1])

    def write(self, path, model):
        path.write_text(json.dumps(model, ensure_ascii=False), encoding="utf-8")
        path.chmod(0o600)

    def extend(self, apply=True):
        return extension.extend(self.prior, self.event, self.dest, apply)

    def test_preview_does_not_write(self):
        self.assertEqual(self.extend(False)["status"], "preview")
        self.assertEqual(set(self.root.iterdir()), {self.prior, self.event})

    def test_complete_sequence_preserves_every_predecessor(self):
        originals = {}
        for index, event in enumerate(self.model["events"][1:], 2):
            self.write(self.event, event)
            self.dest = self.root / f"version-{index}.json"
            originals[self.prior] = self.prior.read_bytes()
            event_bytes = self.event.read_bytes()
            self.assertEqual(self.extend()["status"], "retained")
            self.assertEqual(self.event.read_bytes(), event_bytes)
            actual = json.loads(self.dest.read_text())
            self.assertEqual(actual, {**self.model, "events": self.model["events"][:index]})
            self.assertEqual(stat.S_IMODE(self.dest.stat().st_mode), 0o600)
            self.assertEqual(self.dest.stat().st_nlink, 1)
            self.prior = self.dest
        for path, before in originals.items():
            self.assertEqual(path.read_bytes(), before)
        self.assertEqual(incident.validate(self.dest)["recorded_status"], "fixed-and-verified")

    def test_premature_closure_and_remediation_denied(self):
        for index in (2, 3, 4, 0):
            self.write(self.event, self.model["events"][index])
            self.assertFalse(self.extend()["ok"])
            self.assertFalse(self.dest.exists())

    def test_closed_predecessor_refuses_new_events(self):
        self.write(self.prior, self.model)
        self.assertFalse(self.extend()["ok"])

    def test_failed_retest_cannot_close(self):
        events = self.model["events"][:4]
        events[-1]["original_operation"] = "fail"
        self.write(self.prior, {**self.model, "events": events})
        self.write(self.event, self.model["events"][-1])
        self.assertFalse(self.extend()["ok"])

    def test_backdated_or_extra_field_refusal(self):
        event = self.model["events"][1]
        for changed in ({**event, "at": "2026-12-06T11:00:00Z"}, {**event, "private": "fixture"}, []):
            self.write(self.event, changed)
            self.assertFalse(self.extend()["ok"])

    def test_duplicate_json_keys_denied(self):
        self.event.write_text('{"kind":"diagnosis","kind":"diagnosis"}')
        self.assertFalse(self.extend()["ok"])

    def test_invalid_prior_cannot_be_repaired_by_append(self):
        self.write(self.prior, {**self.model, "events": []})
        self.assertFalse(self.extend()["ok"])

    def test_existing_destination_and_source_alias_never_replaced(self):
        self.dest.write_text("existing")
        self.assertEqual(self.extend()["status"], "destination-exists")
        self.assertEqual(self.dest.read_text(), "existing")
        before = self.prior.read_bytes()
        self.dest = self.prior
        self.assertEqual(self.extend()["status"], "destination-exists")
        self.assertEqual(self.prior.read_bytes(), before)

    def test_nonprivate_or_linked_event_refused(self):
        self.event.chmod(0o644)
        self.assertFalse(self.extend()["ok"])
        self.event.chmod(0o600)
        alias = self.root / "alias"
        os.link(self.event, alias)
        self.assertFalse(self.extend()["ok"])
        alias.unlink()
        alias.symlink_to(self.event)
        self.event = alias
        self.assertFalse(self.extend()["ok"])

    def test_output_byte_budget(self):
        # Existing model may fit as compact JSON but the next formatted
        # snapshot can exceed the storage cap. Refuse before publication.
        event = self.model["events"][1]
        self.write(self.prior, {**self.model, "events": [self.model["events"][0]] +
            [{**event, "detail": "é" * 2048, "evidence": "é" * 2048} for _ in range(5)]})
        self.assertLess(self.prior.stat().st_size, incident.MAX_BYTES)
        self.write(self.event, {**event, "detail": "é" * 2048, "evidence": "é" * 2048})
        self.assertFalse(self.extend()["ok"])
        self.assertFalse(self.dest.exists())

    def test_uncertain_publication_preserves_original(self):
        before = self.prior.read_bytes()
        with patch("ucli.incident_retention.os.fsync", side_effect=[None, OSError("private")]):
            self.assertEqual(self.extend()["status"], "publication-uncertain")
        self.assertEqual(self.prior.read_bytes(), before)
        self.assertTrue(incident.validate(self.dest)["valid"])
        self.assertEqual(self.extend()["status"], "destination-exists")

    def test_cli_output_and_exit(self):
        for flags, expected in (([], 0), (["--apply"], 0), (["--apply"], 1)):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                    patch("subprocess.run", side_effect=AssertionError("execution")), \
                    patch("socket.socket", side_effect=AssertionError("network")):
                code = main(["incident", "extend", str(self.prior), str(self.event), str(self.dest), *flags])
            self.assertEqual(code, expected)
            self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
            self.assertNotIn("EXAMPLE-01", out.getvalue() + err.getvalue())
            self.assertEqual(json.loads(out.getvalue())["ok"], expected == 0)


class ExtensionPlatform(unittest.TestCase):
    def test_unsupported_platform(self):
        with patch("ucli.incident_extension.sys.platform", "win32"):
            self.assertEqual(extension.extend("unused", "unused", "unused", True)["status"], "unsupported-platform")
