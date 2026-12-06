"""Security admission floor; no exploit fixture or runtime bypass."""
import subprocess
import unittest
from unittest.mock import patch
from ucli import sandbox

class BackendSecurityVersionTests(unittest.TestCase):
    def test_exact_versions(self):
        with patch.object(sandbox, "_trusted", return_value=True), patch.object(sandbox.subprocess, "run") as run:
            for output, expected in (
                (b"bubblewrap 0.10.0\n", False),
                (b"bubblewrap 0.11.99\n", False),
                (b"bubblewrap 0.12.0\n", True),
                (b"bubblewrap 1.0.0\n", True),
                (b"bubblewrap 0.12.0-rc1\n", False),
                (b"bubblewrap 0.12.0\nextra\n", False),
                (b"x"*129, False),
                (b"", False),
            ):
                run.return_value = subprocess.CompletedProcess([], 0, output)
                self.assertEqual(sandbox._backend_version_admitted(), expected, output)
            run.return_value = subprocess.CompletedProcess([], 1, b"bubblewrap 0.12.0\n")
            self.assertFalse(sandbox._backend_version_admitted())
            run.side_effect = subprocess.TimeoutExpired("version", 2)
            self.assertFalse(sandbox._backend_version_admitted())

    def test_untrusted_binary_not_executed(self):
        with patch.object(sandbox, "_trusted", return_value=False), patch.object(sandbox.subprocess, "run") as run:
            self.assertFalse(sandbox._backend_version_admitted())
            run.assert_not_called()

    def test_old_backend_no_probe_or_launch(self):
        with patch.object(sandbox, "_backend_ready", return_value=True), patch.object(sandbox, "_backend_version_admitted", return_value=False), patch.object(sandbox.subprocess, "Popen") as popen:
            self.assertFalse(sandbox.status()["available"])
            self.assertIn("security version", sandbox.status()["reason"])
            with self.assertRaisesRegex(ValueError, "security version"):
                sandbox._execute(["true"])
            with self.assertRaises(ValueError):
                sandbox.run(["true"])
            popen.assert_not_called()

    def test_monitor_remains_read_only(self):
        with patch.object(sandbox, "_backend_ready", return_value=True), patch.object(sandbox, "_manager_env", return_value={}), patch.object(sandbox.sandbox_lifecycle, "observe", return_value=dict.fromkeys(("active","transitioning","inactive","failed"),0)), patch.object(sandbox, "_backend_version_admitted", return_value=False) as gate:
            self.assertTrue(sandbox.monitor()["idle"])
            gate.assert_not_called()
