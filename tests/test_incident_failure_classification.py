"""Regression qualification for ambiguous incident publication and known check outcomes."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import incident, incident_extension as extension, incident_observation as obs, incident_retention as ret
from ucli.cli import main
from test_incident import sample


@unittest.skipUnless(sys.platform == "linux", "Linux private publication")
class FailureClassificationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        model = sample()
        self.source = self.root / "source.json"
        self.source.write_text(json.dumps({**model, "events": model["events"][:1]}))
        self.source.chmod(0o600)
        self.event = self.root / "event.json"
        self.event.write_text(json.dumps(model["events"][1]))
        self.event.chmod(0o600)
        self.destination = self.root / "destination.json"
        self.input = self.root / "input"
        self.input.write_text("invalid private fixture")
        self.receipts = self.root / "receipts"
        self.receipts.mkdir(mode=0o700)

    @contextlib.contextmanager
    def close_failure(self):
        real_close = os.close
        real_directory = ret._directory
        descriptors = set()
        def directory(path, stack):
            fd, name = real_directory(path, stack)
            descriptors.add(fd)
            return fd, name
        def close(fd):
            real_close(fd)
            if fd in descriptors:
                descriptors.remove(fd)
                raise OSError("synthetic private close failure")
        with patch.object(ret, "_directory", side_effect=directory), patch.object(ret.os, "close", side_effect=close):
            yield

    def observe(self):
        return obs.observe(self.receipts, "ucli.text.json-check", self.input, True)

    def test_extension_close_after_publication_not_refused(self):
        before = self.source.read_bytes(), self.event.read_bytes()
        with self.close_failure():
            r = extension.extend(self.source, self.event, self.destination, True)
        self.assertEqual(r["status"], "publication-uncertain")
        self.assertTrue(incident.validate(self.destination)["valid"])
        self.assertEqual((self.source.read_bytes(), self.event.read_bytes()), before)

    def test_observer_failed_check_random_fault_preserved(self):
        with patch.object(obs.secrets, "token_hex", side_effect=OSError("private")):
            self.assertEqual(self.observe(), {"schema_version": 1, "ok": False, "status": "failure-not-recorded", "check_exit": 1})
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_observer_schema_failure_preserves_known_exit(self):
        with patch.object(incident, "check", side_effect=ValueError("private")):
            self.assertEqual(self.observe()["check_exit"], 1)
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_observer_close_after_publication_preserves_reference(self):
        with self.close_failure():
            r = self.observe()
        self.assertEqual(r["status"], "failure-recording-uncertain")
        self.assertEqual(r["check_exit"], 1)
        self.assertTrue(incident.validate(self.receipts / (r["reference"] + ".json"))["valid"])

    def test_observer_close_after_success_preserves_exit(self):
        self.input.write_text("{}")
        with self.close_failure():
            r = self.observe()
        self.assertEqual(r, {"schema_version": 1, "ok": False, "status": "check-passed-cleanup-uncertain", "check_exit": 0})
        self.assertEqual(list(self.receipts.iterdir()), [])

    def test_observer_stage_uncertain_preserves_exit_and_no_details(self):
        out, err = io.StringIO(), io.StringIO()
        with patch.object(ret.os, "fsync", side_effect=OSError("private")), patch.object(ret.os, "unlink", side_effect=OSError("private")), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["incident", "observe", str(self.receipts), "ucli.text.json-check", str(self.input), "--apply"])
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out.getvalue()), {"schema_version": 1, "ok": False, "status": "failure-staging-uncertain", "check_exit": 1})
        self.assertNotIn(str(self.root), out.getvalue() + err.getvalue())
        self.assertEqual(len(list(self.receipts.iterdir())), 1)
