import os
import subprocess
import unittest
from unittest.mock import patch
from pathlib import Path
from ucli import native_guard as ng

class NativeGuardTests(unittest.TestCase):
    def test_override_refused(self):
        with patch.dict(os.environ,{"LD_PRELOAD":"fixture"},clear=True):
            with self.assertRaises(ValueError):ng.reject_injection_environment()
        with patch.dict(os.environ,{"PYTHONPATH":"fixture"},clear=True):
            with self.assertRaises(ValueError):ng.reject_injection_environment()
    def test_clean_environment(self):
        with patch.dict(os.environ,{"PATH":"/usr/bin:/bin"},clear=True):
            ng.reject_injection_environment()
    def test_missing_interpreter(self):
        with self.assertRaises(ValueError):ng._paths(["1000-2000 r--p 0 00:00 0 [heap]"],Path("/usr/bin/python"),set())
    def test_outside_mapping(self):
        with self.assertRaisesRegex(ValueError,"outside" if os.name == "posix" else "unrecognized native mapping"):
            ng._paths(["1000-2000 r-xp 0 00:00 1 /tmp/fixture"],Path("/usr/bin/python"),set())
    def test_deleted_mapping(self):
        with self.assertRaises(ValueError):
            ng._paths(["1000-2000 r-xp 0 00:00 1 /usr/bin/python (deleted)"],Path("/usr/bin/python"),set())
    def test_fixed_probe_validates_response(self):
        with patch("ucli.native_guard.subprocess.run",return_value=subprocess.CompletedProcess([],0,b'{"sha256":"bad","entries":1,"bytes":1}')):
            with self.assertRaises(ValueError):ng.fingerprint()
    def test_probe_timeout(self):
        with patch("ucli.native_guard.subprocess.run",side_effect=subprocess.TimeoutExpired([],20)):
            with self.assertRaises(ValueError):ng.fingerprint()
