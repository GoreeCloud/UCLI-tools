import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import registry, sandbox_lab as lab
from ucli.cli import main


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ContractTests(unittest.TestCase):
    def test_probe_requires_exact_marker(self):
        with patch.object(lab, "_python", return_value=("complete", b"wrong")):
            self.assertEqual(lab.probe()["status"], "unexpected-result")
        with patch.object(lab, "_python", return_value=("complete", b"ucli-isolation-probe-v1\n")):
            self.assertTrue(lab.probe()["ok"])

    def test_probe_failure_no_fallback(self):
        with patch.object(lab, "_base", side_effect=ValueError("private")):
            with patch.object(lab, "_execute", side_effect=AssertionError("must not execute")):
                result = lab.probe()
        self.assertFalse(result["ok"])
        self.assertNotIn("private", json.dumps(result))
        self.assertFalse(result["production_authorized"])
        self.assertFalse(result["hostile_workload_qualified"])

    def test_browser_fixture_requires_real_js_marker(self):
        with patch.object(lab, "_browser", return_value=("complete", lab.FIXTURE)):
            self.assertFalse(lab.browser_fixture("fixture", "a"*64)["ok"])
        with patch.object(lab, "_browser", return_value=("complete", b'<p id="result">ucli-render-verified</p>')):
            self.assertTrue(lab.browser_fixture("fixture", "a"*64)["ok"])
        with patch.object(lab, "_browser", return_value=("browser-sandbox-unavailable", b"private")):
            result = lab.browser_fixture("fixture", "a"*64)
            self.assertFalse(result["ok"])
            self.assertEqual(result["status"], "browser-sandbox-unavailable")
            self.assertIsNone(result["dom_sha256"])
            self.assertNotIn("private", json.dumps(result))

    def test_cli_failure_and_registry_scope(self):
        out = io.StringIO()
        with patch.object(lab, "probe", return_value=lab.receipt("probe", "refused")), contextlib.redirect_stdout(out):
            self.assertEqual(main(["sandbox", "probe"]), 1)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        for id in ("ucli.sandbox.probe", "ucli.sandbox.python", "ucli.browser.inventory",
                   "ucli.browser.fixture", "ucli.browser.render", "ucli.sandbox.plan", "ucli.sandbox.run"):
            row = registry.describe(id)["capabilities"][0]
            self.assertEqual(row["mesh"]["state"], "required-unqualified")
            self.assertFalse(row["remote_execution_allowed"])
            self.assertFalse(row["mesh"]["production_authorized"])

    def test_non_linux_refuses(self):
        with patch.object(sys, "platform", "win32"), patch.object(lab, "_execute", side_effect=AssertionError("must not execute")):
            self.assertFalse(lab.python_reviewed("unused", "a"*64)["ok"])
            self.assertFalse(lab.browser_inventory("unused")["ok"])
            self.assertFalse(lab.browser_render("unused", "a"*64, "unused", "b"*64)["ok"])


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "getuid") and os.getuid() != 0,
                     "non-root Linux input and bundle tests")
class PrivateInputTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.input = self.root / "payload"
        self.payload = b"print('fixture')\n"
        self.input.write_bytes(self.payload)
        self.input.chmod(0o600)

    def test_reviewed_bytes_only(self):
        with patch.object(lab, "_python", return_value=("complete", b"fixture\n")) as execute:
            result = lab.python_reviewed(str(self.input), sha(self.payload))
            execute.assert_called_once_with(self.payload)
        self.assertTrue(result["ok"])
        self.assertEqual(result["stdout"], "fixture\n")
        self.assertEqual(result["stdout_sha256"], sha(b"fixture\n"))

    def test_wrong_pin_bad_mode_symlink_hardlink_and_fifo_refused(self):
        with patch.object(lab, "_python", side_effect=AssertionError("must not execute")):
            self.assertFalse(lab.python_reviewed(str(self.input), "0"*64)["ok"])
            self.input.chmod(0o644)
            self.assertFalse(lab.python_reviewed(str(self.input), sha(self.payload))["ok"])
            self.input.chmod(0o600)
            link = self.root / "link"
            link.symlink_to(self.input)
            self.assertFalse(lab.python_reviewed(str(link), sha(self.payload))["ok"])
            hard = self.root / "hard"
            os.link(self.input, hard)
            self.assertFalse(lab.python_reviewed(str(self.input), sha(self.payload))["ok"])
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            self.assertFalse(lab.python_reviewed(str(fifo), sha(self.payload))["ok"])

    def test_oversize_and_non_utf8_refused(self):
        for data in (b"x"*(lab.MAX_INPUT+1), b"\xff"):
            self.input.write_bytes(data)
            with patch.object(lab, "_python", side_effect=AssertionError("must not execute")):
                self.assertFalse(lab.python_reviewed(str(self.input), sha(data))["ok"])

    def test_browser_render_refuses_until_fixture_passes(self):
        with patch.object(lab, "_browser", return_value=("browser-sandbox-unavailable", b"")) as run:
            result = lab.browser_render(str(self.input), sha(self.payload), "fixture", "a"*64)
            run.assert_called_once_with(lab.FIXTURE, "fixture", "a"*64)
        self.assertFalse(result["ok"])
        self.assertNotIn("dom", result)

    def test_browser_render_exact_reviewed_input(self):
        marker = b'<p id="result">ucli-render-verified</p>'
        with patch.object(lab, "_browser", side_effect=[("complete", marker), ("complete", b"<html>fixture</html>")]) as run:
            result = lab.browser_render(str(self.input), sha(self.payload), "fixture", "a"*64)
        self.assertEqual(run.call_count, 2)
        run.assert_called_with(self.payload, "fixture", "a"*64)
        self.assertTrue(result["ok"])
        self.assertEqual(result["dom"], "<html>fixture</html>")

    def test_pipeline_plan_inert_and_validated(self):
        model = {"schema_version": 1, "stdin": "b\na\nb\n", "stages": ["sort-lines", "unique-lines"]}
        data = json.dumps(model).encode()
        self.input.write_bytes(data)
        with patch.object(lab, "_execute", side_effect=AssertionError("must not execute")):
            result = lab.pipeline_plan(str(self.input), sha(data))
        self.assertTrue(result["ok"])
        self.assertFalse(result["executed"])
        self.assertNotIn("stdin", result)
        for invalid in (
                {**model, "stages": ["/bin/sh"]},
                {**model, "stages": ["sort-lines"]*9},
                {**model, "schema_version": True},
                {**model, "arguments": ["--compress-program=sh"]}):
            data = json.dumps(invalid).encode()
            self.input.write_bytes(data)
            with patch.object(lab, "_execute", side_effect=AssertionError("must not execute")):
                self.assertFalse(lab.pipeline_run(str(self.input), sha(data))["ok"])
        data = b'{"schema_version":1,"stdin":"a","stdin":"b","stages":["sort-lines"]}'
        self.input.write_bytes(data)
        self.assertFalse(lab.pipeline_plan(str(self.input), sha(data))["ok"])

    def test_pipeline_failure_withholds_output_and_stops(self):
        data = json.dumps({"schema_version": 1, "stdin": "x", "stages": ["sort-lines","unique-lines","count-lines"]}).encode()
        self.input.write_bytes(data)
        with patch.object(lab, "_base", return_value=["/usr/bin/bwrap"]), patch.object(lab, "_execute", side_effect=[("complete", b"x"), ("timeout", b"private")]) as run:
            result = lab.pipeline_run(str(self.input), sha(data))
        self.assertEqual(run.call_count, 2)
        self.assertEqual(result["stages_completed"], 1)
        self.assertEqual(result["status"], "timeout")
        self.assertNotIn("stdout", result)
        self.assertNotIn("private", json.dumps(result))

    def test_runtime_tree_pin_and_drift(self):
        root = self.root / "chromium-1234" / "chrome-linux64"
        root.mkdir(parents=True, mode=0o700)
        binary = root / "chrome"
        binary.write_bytes(b"synthetic not executable")
        binary.chmod(0o700)
        data = root / "resource"
        data.write_bytes(b"fixture")
        with patch.object(Path, "home", return_value=self.root):
            first = lab.browser_inventory(str(root))
            self.assertTrue(first["ok"])
            self.assertEqual(first["entries"], 3)
            self.assertEqual(lab._browser_runtime(str(root), first["runtime_sha256"]), root)
            data.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                lab._browser_runtime(str(root), first["runtime_sha256"])
            link = root / "link"
            link.symlink_to(data)
            self.assertFalse(lab.browser_inventory(str(root))["ok"])
            link.unlink()
            root.chmod(0o775)
            self.assertFalse(lab.browser_inventory(str(root))["ok"])

    def test_browser_launch_contract_no_unsandboxed_fallback(self):
        root = self.root / "chromium-1234" / "chrome-linux64"
        with patch.object(lab, "_base", return_value=["/usr/bin/bwrap", "--unshare-net"]) as base, \
             patch.object(lab, "_browser_runtime", return_value=root), \
             patch.object(lab, "_execute", return_value=("engine-failed", b"")) as execute:
            result = lab.browser_fixture(str(root), "a"*64)
        base.assert_called_once_with(browser=True)
        args, data = execute.call_args.args
        self.assertIn("--unshare-net", args)
        self.assertIn("--remount-ro", args)
        self.assertIn("--dump-dom", args)
        self.assertIn("file:///fixture.html", args)
        self.assertNotIn("--no-sandbox", args)
        self.assertNotIn("--disable-setuid-sandbox", args)
        self.assertEqual(data, lab.FIXTURE)
        self.assertFalse(result["ok"])


@unittest.skipUnless(os.environ.get("UCLI_SANDBOX_RUNTIME_TESTS") == "1",
                     "explicit opt-in real isolated Linux fixture")
class RuntimeTests(unittest.TestCase):
    def test_actual_probe(self):
        self.assertTrue(lab.probe()["ok"])

    def test_actual_reviewed_python_and_loopback_denial(self):
        with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(0.2)
            path = Path(tmp) / "script.py"
            sentinel = Path(tmp) / "synthetic-host-marker"
            sentinel.write_text("fixture")
            script = f"""import os, pathlib, socket
assert not pathlib.Path({str(sentinel)!r}).exists()
assert os.environ.get('UCLI_SENTINEL') is None
assert os.environ['HOME'] == '/tmp/home'
try:
    socket.create_connection(('127.0.0.1', {listener.getsockname()[1]}), timeout=0.25)
except OSError:
    print('host-loopback-denied')
else:
    raise AssertionError('host loopback accessible')
""".encode()
            path.write_bytes(script)
            path.chmod(0o600)
            with patch.dict(os.environ, {"UCLI_SENTINEL": "synthetic"}):
                result = lab.python_reviewed(str(path), sha(script))
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["stdout"], "host-loopback-denied\n")
            with self.assertRaises(socket.timeout):
                listener.accept()

    def test_actual_fixed_native_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            data = json.dumps({"schema_version":1, "stdin":"b\na\nb\n",
                               "stages":["sort-lines","unique-lines","count-lines"]}).encode()
            path.write_bytes(data)
            path.chmod(0o600)
            result = lab.pipeline_run(str(path), sha(data))
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["stages_completed"], 3)
            self.assertEqual(result["stdout"].strip(), "2")

    def test_actual_timeout_and_output_limit(self):
        with patch.object(lab, "DEADLINE", 1):
            status, raw = lab._python(b"import time; time.sleep(5)")
        self.assertEqual((status, raw), ("timeout", b""))
        status, raw = lab._python(b"print('x'*1048576)")
        self.assertEqual((status, raw), ("output-limit", b""))


if __name__ == "__main__":
    unittest.main()
