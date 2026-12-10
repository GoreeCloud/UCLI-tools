import contextlib
import io
import json
import unittest
from unittest.mock import patch
from ucli import doctor
from ucli.cli import main


class DoctorTests(unittest.TestCase):
    def observe(self, disk=90, memory=50, platform="linux", cpu=4):
        with patch("ucli.doctor.sys.platform", platform), patch("ucli.doctor.os.cpu_count", return_value=cpu), patch("ucli.doctor.system.disk", return_value={"total_bytes":100,"free_bytes":disk}), patch("ucli.doctor.system.memory", return_value={"MemTotal_bytes":100,"MemAvailable_bytes":memory}):
            return doctor.resources("private-path")

    def test_observed_and_privacy(self):
        r = self.observe()
        self.assertTrue(r["ok"])
        self.assertTrue(r["complete"])
        self.assertEqual(r["status"], "observed")
        for key in ("health_certified","repair_attempted","authorization_granted"):
            self.assertFalse(r[key])
        self.assertNotIn("private-path", json.dumps(r))

    def test_advisory_boundary(self):
        self.assertEqual(self.observe(disk=10)["status"], "observed")
        r = self.observe(disk=9)
        self.assertEqual(r["status"], "attention")
        self.assertFalse(r["ok"])
        self.assertTrue(r["complete"])
        self.assertEqual(r["checks"]["filesystem"]["available_basis_points"], 900)

    def test_unsupported_is_not_healthy(self):
        with patch("ucli.doctor.system.memory", side_effect=AssertionError("must not read")):
            with patch("ucli.doctor.sys.platform", "win32"), patch("ucli.doctor.system.disk", return_value={"total_bytes":100,"free_bytes":90}):
                r=doctor.resources(".")
        self.assertEqual(r["checks"]["memory"]["state"], "unsupported")
        self.assertFalse(r["complete"])
        self.assertFalse(r["ok"])

    def test_missing_and_invalid_observations(self):
        for value in (-1,101,None,True):
            r=self.observe(disk=value)
            self.assertEqual(r["checks"]["filesystem"]["state"], "unavailable")
            self.assertFalse(r["ok"])
        self.assertEqual(self.observe(cpu=None)["status"], "partial")

    def test_probe_error_is_redacted(self):
        with patch("ucli.doctor.system.disk", side_effect=OSError("private-marker")), patch("ucli.doctor.sys.platform", "linux"), patch("ucli.doctor.system.memory", return_value={}):
            r=doctor.resources("private-path")
        self.assertEqual(r["status"], "partial")
        self.assertNotIn("private-marker", json.dumps(r))
        self.assertNotIn("private-path", json.dumps(r))

    def test_cli_output_and_exit(self):
        for status,code in (("observed",0),("attention",1),("partial",1)):
            data={"ok":code==0,"status":status}
            out=io.StringIO()
            with patch("ucli.doctor.resources", return_value=data), contextlib.redirect_stdout(out):
                self.assertEqual(main(["system","doctor","."]),code)
            self.assertEqual(json.loads(out.getvalue()),data)
