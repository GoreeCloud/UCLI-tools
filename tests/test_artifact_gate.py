import hashlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "tools/artifact-gate"


def load(name):
    spec = importlib.util.spec_from_file_location("gate_" + name, ROOT / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate, send = load("gate"), load("send")
SHA = "0" * 64


@unittest.skipUnless(sys.platform == "linux", "Linux gate only")
class GateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.base = self.home / ".local/share/ucli-upload-gate"
        self.incoming, self.calls, self.code = self.base / "incoming", [], 0
        self.addCleanup(os.umask, os.umask(0o077))

    def run_(self, arguments, **options):
        self.calls.append((arguments, options))
        return types.SimpleNamespace(returncode=self.code, stdout=b"{}\n", stderr=b"")

    def ask(self, text, data=b""):
        output = io.BytesIO()
        return gate.serve(text, self.home, io.BytesIO(data), output, self.run_), output.getvalue().decode()

    def put(self, name="App-build6.apk", data=b"build", **changes):
        size, sha = changes.get("size", len(data)), changes.get("sha", hashlib.sha256(data).hexdigest())
        return self.ask(f"put {name} {size} {sha}", data)

    def test_everything_else_is_refused(self):
        for text in ("", "sh", "bash -i", "ls", "plan", "plan Android", "plan Phone app -", "plan Android ../app -", "plan Android app ../x",
                     "plan Android app -x", "plan Android app /etc/passwd", "plan Android app .hidden", "plan Android app a;id", "plan Android app $(id)",
                     "plan Android app a b", "plan  Android app -", " plan Android app -", "plan Android app -\n", "publish Android app -",
                     f"publish Android app - {SHA} --apply", f"publish Android app - {SHA[:-1]}", f"publish Android app - {SHA.upper()[:-1]}G", "status Android app extra",
                     "status Linux System Manager", "status Linux System%20", "status Linux %20System", "status Linux System%20%20Manager", "status Linux System%2FManager", "status Linux a.b", f"put ../x 1 {SHA}", f"put x 0 {SHA}", f"put x -1 {SHA}", "put x 1 abc", "version --all", "VERSION", "scp -t /tmp", "/usr/lib/openssh/sftp-server",
                     "rsync --server . .", "plan Android app \u0661"):
            with self.subTest(text=text):
                self.assertEqual(self.ask(text), (1, "refused: request not allowed\n"))
        self.assertEqual((self.calls, list(self.incoming.iterdir())), ([], []))

    def test_fixed_commands(self):
        self.assertEqual(self.ask("version"), (0, "artifact-gate 2\n"))
        self.assertEqual(self.put()[0], 0)
        file, config = str(self.incoming / "App-build6.apk"), str(self.home / ".config/ucli/artifact-publish.json")
        for text, expected in ((f"plan Android app App-build6.apk", ["publish-plan", config, "Android", "app", file]), ("plan Android app -", ["publish-plan", config, "Android", "app", "-"]),
                               (f"publish Android app App-build6.apk {SHA}", ["publish", config, "Android", "app", file, SHA, "--apply"]),
                               ("status Web gc-ui", ["publish-status", config, "Web", "gc-ui"]), ("resolve Web gc-ui", ["publish-resolve", config, "Web", "gc-ui", "--apply"])):
            self.assertEqual(self.ask(text)[0], 0)
            arguments, options = self.calls[-1]
            self.assertEqual(arguments, [str(self.home / ".local/bin/ucli"), "artifact", *expected])
            self.assertEqual((set(options["env"]), options["stdin"]), ({"HOME", "PATH", "LANG"}, subprocess.DEVNULL))
            self.assertNotIn("shell", options)
        self.assertEqual(list(self.incoming.iterdir()), [])
        self.ask("status Linux System%20Manager")
        self.assertEqual(self.calls[-1][0][-2:], ["Linux", "System Manager"])

    def test_failed_upload_keeps_the_file(self):
        self.put()
        self.code = 1
        self.assertEqual(self.ask(f"publish Android app App-build6.apk {SHA}")[0], 1)
        self.assertTrue((self.incoming / "App-build6.apk").exists())

    def test_missing_file(self):
        self.assertEqual(self.ask("plan Android app App-build6.apk")[1], "refused: send the file first\n")

    def test_received_bytes_must_match(self):
        for changes in ({"size": 4}, {"size": 6}, {"sha": SHA}, {"size": gate.LIMIT + 1}):
            self.assertEqual(self.put(**changes)[0], 1)
        self.assertEqual(list(self.incoming.iterdir()), [])
        self.assertEqual((self.put()[0], self.put()[0]), (0, 0))
        self.assertIn("different file", self.put(data=b"other")[1])
        self.assertEqual((self.incoming / "App-build6.apk").read_bytes(), b"build")
        self.assertEqual((self.incoming / "App-build6.apk").stat().st_mode & 0o777, 0o600)

    def test_waiting_files_are_limited(self):
        for number in range(gate.MAX_FILES):
            self.assertEqual(self.put(f"f{number}")[0], 0)
        self.assertIn("too many", self.put("more")[1])
        os.utime(self.incoming / "f0", (time.time() - gate.KEEP_SECONDS - 60,) * 2)
        self.assertEqual(self.put("more")[0], 0)
        self.assertFalse((self.incoming / "f0").exists())

    def test_links_and_open_folders_are_refused(self):
        outside = self.home / "secret"
        outside.write_bytes(b"secret")
        self.ask("version")
        (self.incoming / "link").symlink_to(outside)
        with self.assertRaises(OSError):
            self.put("link", b"secret")
        self.incoming.chmod(0o755)
        with self.assertRaises(gate.Refused):
            self.ask("version")

    def test_log_has_no_refused_text(self):
        self.ask("something private")
        self.ask("version")
        lines = (self.base / "log").read_text().splitlines()
        self.assertTrue(lines[0].endswith("exit=1 refused") and lines[1].endswith("exit=0 version"))
        self.assertEqual((self.base / "log").stat().st_mode & 0o777, 0o600)

    def test_process_uses_only_the_ssh_request(self):
        environment = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        for extra, arguments, expected in (({"SSH_ORIGINAL_COMMAND": "version"}, [], 0), ({}, [], 1), ({"SSH_ORIGINAL_COMMAND": "version"}, ["x"], 1),
                                           ({"SSH_ORIGINAL_COMMAND": "version" + " " * 600}, [], 1)):
            done = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "gate.py"), *arguments], env={**environment, **extra}, capture_output=True, stdin=subprocess.DEVNULL)
            self.assertEqual(done.returncode, expected)


class SendTests(unittest.TestCase):
    def test_requests(self):
        with tempfile.TemporaryDirectory() as temp:
            file, seen = Path(temp) / "a.tgz", []
            file.write_bytes(b"abc")
            sha = hashlib.sha256(b"abc").hexdigest()
            record = lambda request, data=b"": seen.append((request, data)) or 0
            self.assertEqual(send.main(["plan", "Web", "ui", str(file)], record), 0)
            self.assertEqual(send.main(["publish", "Web", "ui", "-", SHA], record), 0)
            self.assertEqual(send.main(["status", "Web", "ui"], record), 0)
            self.assertEqual(seen, [(f"put a.tgz 3 {sha}", b"abc"), ("plan Web ui a.tgz", b""), (f"publish Web ui - {SHA}", b""), ("status Web ui", b"")])
            self.assertEqual(send.main(["plan", "Web", "ui", str(file)], lambda *_: 7), 7)
            self.assertEqual((send.main(["status", "Linux", "System Manager"], record), seen[-1][0]), (0, "status Linux System%20Manager"))


if __name__ == "__main__":
    unittest.main()
