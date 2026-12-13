"""Contract and opt-in real runtime tests for Replay and system Chromium."""
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import sandbox_lab as lab, sandbox_replay as replay, browser_system as browser
from ucli import registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


@unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux required")
class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.plan = self.root / "plan.json"
        self.receipt = self.root / "receipt.json"
        self.plan_sha = self.write(self.plan, {"schema_version": 1, "stdin": "private-data\na\na\n",
                                             "stages": ["sort-lines", "unique-lines", "count-lines"]})
        self.outputs = [("complete", b"a\na\nprivate-data\n"),
                        ("complete", b"a\nprivate-data\n"), ("complete", b"2\n")]

    def write(self, path, obj):
        raw = json.dumps(obj).encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        return sha(raw)

    def make_record(self):
        with patch.object(replay.guard, "_run", side_effect=self.outputs):
            return replay.record(str(self.plan), self.plan_sha)

    def test_record_and_match(self):
        receipt = self.make_record()
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["stages_completed"], 3)
        self.assertNotIn("private-data", json.dumps(receipt))
        self.assertFalse(receipt["signature_verified"])
        self.assertFalse(receipt["authorization_granted"])
        self.assertFalse(receipt["environment_fully_pinned"])
        self.assertEqual(receipt["witness"]["stages"][-1]["output_sha256"], sha(b"2\n"))
        pin = self.write(self.receipt, receipt)
        with patch.object(replay.guard, "_run", side_effect=self.outputs) as run:
            result = replay.replay(str(self.plan), self.plan_sha, str(self.receipt), pin)
        self.assertTrue(result["ok"])
        self.assertTrue(result["matching"])
        self.assertEqual(run.call_count, 3)
        self.assertEqual(result["witness_sha256"], receipt["witness_sha256"])

    def test_tamper_and_plan_mismatch_refuse_before_execution(self):
        record = self.make_record()
        pin = self.write(self.receipt, record)
        with patch.object(replay.guard, "_run", side_effect=AssertionError("must not run")):
            self.assertFalse(replay.replay(str(self.plan), self.plan_sha, str(self.receipt), "0"*64)["ok"])
            alternate = self.write(self.plan, {"schema_version": 1, "stdin": "other", "stages": ["count-lines"]})
            self.assertEqual(replay.replay(str(self.plan), alternate, str(self.receipt), pin)["status"], "plan-mismatch")
            record["witness"]["stages"][0]["output_sha256"] = "0"*64
            self.assertFalse(replay.replay(str(self.plan), alternate, str(self.receipt), self.write(self.receipt, record))["ok"])

    def test_invalid_schema_and_nonprivate_receipt(self):
        record = self.make_record()
        for key, value in (("ok", 1), ("authorization_granted", True), ("extra", "private")):
            broken = dict(record, **{key: value})
            with patch.object(replay.guard, "_run", side_effect=AssertionError("must not run")):
                self.assertFalse(replay.replay(str(self.plan), self.plan_sha, str(self.receipt), self.write(self.receipt, broken))["ok"])
        pin = self.write(self.receipt, record)
        self.receipt.chmod(0o644)
        with patch.object(replay.guard, "_run", side_effect=AssertionError("must not run")):
            self.assertFalse(replay.replay(str(self.plan), self.plan_sha, str(self.receipt), pin)["ok"])

    def test_divergence_has_only_stage_indexes(self):
        pin = self.write(self.receipt, self.make_record())
        outputs = self.outputs[:]
        outputs[1] = ("complete", b"different")
        with patch.object(replay.guard, "_run", side_effect=outputs):
            result = replay.replay(str(self.plan), self.plan_sha, str(self.receipt), pin)
        self.assertEqual(result["status"], "witness-mismatch")
        self.assertEqual(result["mismatched_stages"], [2])
        self.assertNotIn("different", json.dumps(result))

    def test_failed_stage_withholds_partial_evidence(self):
        with patch.object(replay.guard, "_run", side_effect=[self.outputs[0], ("timeout", b"partial")]) as run:
            result = replay.record(str(self.plan), self.plan_sha)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stages_completed"], 1)
        self.assertNotIn("witness", result)
        self.assertNotIn("partial", json.dumps(result))
        self.assertEqual(run.call_count, 2)

    @unittest.skipUnless(os.environ.get("UCLI_RESOURCE_RUNTIME_TESTS") == "1", "opt-in transient user services")
    def test_actual_guarded_record_and_replay(self):
        receipt = replay.record(str(self.plan), self.plan_sha)
        self.assertTrue(receipt["ok"], receipt)
        pin = self.write(self.receipt, receipt)
        result = replay.replay(str(self.plan), self.plan_sha, str(self.receipt), pin)
        self.assertTrue(result["matching"], result)
        self.assertEqual(receipt["witness"]["stages"][-1]["output_sha256"], sha(b"2\n"))


class BrowserTests(unittest.TestCase):
    def test_fixed_profile_and_recheck(self):
        with patch.object(browser, "_verify") as verify, patch.object(lab, "_base", return_value=["bwrap"]) as base, patch.object(lab, "_chromium", return_value=("complete", b"fixture")) as chromium:
            self.assertEqual(browser._render(b"input", "a"*64), ("complete", b"fixture"))
        self.assertEqual(verify.call_count, 2)
        base.assert_called_once_with(browser=True)
        chromium.assert_called_once_with(["bwrap"], b"input", "/usr/lib/chromium/chromium")

    def test_drift_after_launch_withholds_success(self):
        with patch.object(browser, "_verify", side_effect=[None, ValueError("drift")]), patch.object(lab, "_base", return_value=["bwrap"]), patch.object(lab, "_chromium", return_value=("complete", b'<p id="result">ucli-render-verified</p>')):
            self.assertFalse(browser.fixture("a"*64)["ok"])

    def test_wrong_pin_no_execution(self):
        with patch.object(browser, "_inventory", return_value=(browser.ROOT, "b"*64, 1, 1)), patch.object(lab, "_base", side_effect=AssertionError("must not run")):
            self.assertFalse(browser.fixture("a"*64)["ok"])

    def test_no_fallback_and_marker_required(self):
        for status, raw in (("complete", b"wrong"), ("browser-sandbox-unavailable", b"private")):
            with patch.object(browser, "_render", return_value=(status, raw)):
                result = browser.fixture("a"*64)
            self.assertFalse(result["ok"])
            self.assertFalse(result["native_sandbox_independently_verified"])
            self.assertFalse(result["aggregate_resource_qualified"])
            self.assertNotIn("private", json.dumps(result))

    @unittest.skipUnless(sys.platform == "linux" and os.getuid() != 0, "non-root Linux required")
    def test_reviewed_render_requires_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.html"
            data = b"<p>private</p>"
            path.write_bytes(data)
            path.chmod(0o600)
            with patch.object(browser, "fixture", return_value={"ok": False, "status": "browser-sandbox-unavailable"}), patch.object(browser, "_render", side_effect=AssertionError("must not run")):
                self.assertFalse(browser.render(str(path), sha(data), "a"*64)["ok"])

    @unittest.skipUnless(os.environ.get("UCLI_SYSTEM_BROWSER_RUNTIME_TESTS") == "1", "opt-in system browser")
    def test_actual_system_chromium(self):
        inv = browser.inventory()
        self.assertTrue(inv["ok"], inv)
        pin = inv["runtime_sha256"]
        result = browser.fixture(pin)
        self.assertTrue(result["ok"], result)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.html"
            data = b'<p id="probe">pending</p><script>document.getElementById("probe").textContent="rendered-local";</script>'
            path.write_bytes(data)
            path.chmod(0o600)
            result = browser.render(str(path), sha(data), pin)
            self.assertTrue(result["ok"], result)
            self.assertIn('<p id="probe">rendered-local</p>', result["dom"])
            self.assertFalse(browser.render(str(path), "0"*64, pin)["ok"])

    @unittest.skipUnless(os.environ.get("UCLI_SYSTEM_BROWSER_RUNTIME_TESTS") == "1", "opt-in system browser")
    def test_actual_browser_cannot_connect_to_host_loopback(self):
        inv = browser.inventory()
        self.assertTrue(inv["ok"], inv)
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(0.2)
            port = listener.getsockname()[1]
            path = Path(tmp) / "fixture.html"
            data = ('<p id="probe">pending</p><script>let p=document.getElementById("probe");'
                    'fetch("http://127.0.0.1:'+str(port)+'/",{mode:"no-cors"})'
                    '.then(()=>p.textContent="unexpected").catch(()=>p.textContent="blocked");</script>').encode()
            path.write_bytes(data)
            path.chmod(0o600)
            result = browser.render(str(path), sha(data), inv["runtime_sha256"])
            self.assertTrue(result["ok"], result)
            self.assertIn('<p id="probe">blocked</p>', result["dom"])
            with self.assertRaises(socket.timeout):
                listener.accept()

    def test_registry_nonremote(self):
        for capability in ("ucli.sandbox.record", "ucli.sandbox.replay", "ucli.browser.system-inventory",
                           "ucli.browser.system-fixture", "ucli.browser.system-render"):
            record = registry.describe(capability)["capabilities"][0]
            self.assertEqual(record["mesh"]["state"], "required-unqualified")
            self.assertFalse(record["remote_execution_allowed"])


if __name__ == "__main__":
    unittest.main()
