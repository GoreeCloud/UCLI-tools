"""Synthetic tests; never use a real TPM, system manager, vault or mount."""
import base64
import contextlib
import importlib.util
import io
import json
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "auth_tpm_canary", Path(__file__).resolve().parents[1] / "tools/auth_tpm_canary.py")
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)


class CanaryTests(unittest.TestCase):
    def test_explicit_opt_in_required(self):
        with patch.object(canary, "execute", side_effect=AssertionError("execution")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(canary.main([]), 2)
        self.assertEqual(json.loads(out.getvalue())["status"], "not-run")

    def test_nonroot_refused(self):
        with patch.object(canary.sys, "platform", "linux"), patch.object(canary.os, "geteuid", return_value=1000, create=True), patch.object(canary, "execute", side_effect=AssertionError("execution")), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(canary.main(["--apply-synthetic"]), 1)
        self.assertEqual(json.loads(out.getvalue())["status"], "owner-root-required")

    def test_no_host_key_read(self):
        meta = SimpleNamespace(st_mode=stat.S_IFREG | 0o400, st_uid=0, st_nlink=1, st_size=32)
        with patch.object(canary.os, "stat", return_value=meta), patch("builtins.open", side_effect=AssertionError("secret read")):
            self.assertTrue(canary.root_key_ready())
            meta.st_nlink = 2
            self.assertFalse(canary.root_key_ready())

    def test_explicit_tpm_and_pcr(self):
        cmd = canary.seal_command("/run/test.cred")
        self.assertIn("--with-key=host+tpm2", cmd)
        self.assertIn("--tpm2-pcrs=7", cmd)
        self.assertEqual(cmd[-3:], ["encrypt", "-", "/run/test.cred"])

    def test_delivery_sandbox(self):
        cmd = canary.service_command("/run/test.cred", "a"*64, "synthetic.service")
        for v in ("--property=DynamicUser=yes", "--property=NoNewPrivileges=yes",
                  "--property=PrivateNetwork=yes", "--property=LimitCORE=0",
                  "--property=MemorySwapMax=0", "--property=ProtectSystem=strict",
                  "--property=LoadCredentialEncrypted=gc-auth-synthetic-canary:/run/test.cred",
                  "--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
                  "--property=SystemCallFilter=~@network-io", "--property=PrivateDevices=yes",
                  "--property=TasksMax=64", "--property=Restart=no",
                  "--property=KillMode=control-group", "--wait", "--collect"):
            self.assertIn(v, cmd)
        self.assertNotIn("--user", cmd)

    def test_tamper_changes_binary_envelope(self):
        raw = bytes(range(64))
        altered = base64.b64decode(canary.corrupt_ciphertext(base64.b64encode(raw)))
        self.assertEqual(altered[:-1], raw[:-1])
        self.assertNotEqual(altered[-1], raw[-1])
        with self.assertRaises(ValueError):
            canary.corrupt_ciphertext(base64.b64encode(b"short"))

    def test_rehearsal_and_negative_control(self):
        result = {}
        with tempfile.TemporaryDirectory() as d:
            def run(argv, timeout, data=None):
                if "encrypt" in argv:
                    self.assertEqual(data, b"x"*32)
                    Path(argv[-1]).write_bytes(base64.b64encode(bytes(range(64))))
                    return 0
                return 1 if "corrupt.cred" in argv[-2] else 0
            with patch.object(canary, "execute", side_effect=run), patch.object(canary, "deliver", return_value=True) as deliver:
                self.assertEqual(canary.rehearsal(d, b"x"*32, result), "synthetic-pass")
                self.assertEqual(deliver.call_count, 2)
            self.assertEqual(result, {"sealed": True, "service_delivery": True, "tamper_rejected": True, "positive_recovery": True})

    def test_seal_failure_stops(self):
        with tempfile.TemporaryDirectory() as d, patch.object(canary, "execute", return_value=1), patch.object(canary, "deliver", side_effect=AssertionError("delivery")):
            self.assertEqual(canary.rehearsal(d, b"x"*32, {}), "seal-failed")

    def test_tamper_acceptance_stops(self):
        with tempfile.TemporaryDirectory() as d:
            def run(argv, timeout, data=None):
                if "encrypt" in argv:
                    Path(argv[-1]).write_bytes(base64.b64encode(bytes(range(64))))
                return 0
            with patch.object(canary, "execute", side_effect=run), patch.object(canary, "deliver", return_value=True) as deliver:
                self.assertEqual(canary.rehearsal(d, b"x"*32, {}), "tamper-not-rejected")
                self.assertEqual(deliver.call_count, 1)

    def test_missing_host_key_refused_without_read(self):
        with patch.object(canary.os, "stat", side_effect=FileNotFoundError), patch("builtins.open", side_effect=AssertionError("secret read")):
            self.assertFalse(canary.root_key_ready())

    def test_existing_unit_refused(self):
        with patch.object(canary, "unit_absent", return_value=False), patch.object(canary, "execute", side_effect=AssertionError("existing unit touched")):
            self.assertFalse(canary.deliver("/run/test.cred", "a"*64))

    def test_success_requires_collection(self):
        with patch.object(canary, "unit_absent", return_value=True), patch.object(canary, "wait_absent", return_value=True), patch.object(canary, "execute", return_value=0) as run:
            self.assertTrue(canary.deliver("/run/test.cred", "a"*64))
            self.assertEqual(run.call_count, 1)

    def test_corrective_stop_never_passes(self):
        with patch.object(canary, "unit_absent", return_value=True), patch.object(canary, "wait_absent", side_effect=[False, True]), patch.object(canary, "execute", return_value=0) as run:
            self.assertFalse(canary.deliver("/run/test.cred", "a"*64))
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args.args[0][:3], [canary.CTL, "--system", "stop"])

    def test_timeout_still_reconciles(self):
        with patch.object(canary, "unit_absent", return_value=True), patch.object(canary, "wait_absent", side_effect=[False, True]), patch.object(canary, "execute", side_effect=[subprocess.TimeoutExpired("fixture", 40), 0]) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                canary.deliver("/run/test.cred", "a"*64)
            self.assertEqual(run.call_count, 2)

    def test_unverified_cleanup_fails_closed(self):
        with patch.object(canary, "unit_absent", return_value=True), patch.object(canary, "wait_absent", side_effect=[False, False]), patch.object(canary, "execute", return_value=0):
            with self.assertRaises(canary.CleanupUnverified):
                canary.deliver("/run/test.cred", "a"*64)

    def test_collection_probe_requires_exact_success(self):
        with patch.object(canary.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=b"not-found\n")):
            self.assertTrue(canary.unit_absent("fixture.service"))
        for code, output in [(1, b"not-found\n"), (0, b"loaded\n"), (0, b"not-found\nextra")]:
            with patch.object(canary.subprocess, "run", return_value=SimpleNamespace(returncode=code, stdout=output)):
                self.assertFalse(canary.unit_absent("fixture.service"))
