import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ucli import mount_guard

def sample(dev=7, uid=1000, mode=0o40700):
    return SimpleNamespace(st_dev=dev, st_uid=uid, st_mode=mode)

class MountGuardTests(unittest.TestCase):
    def verdict(self, actual="TEST-UUID", options="rw,nodev,nosuid,noexec",
                mount=None, export=None):
        return mount_guard._verdict("TEST-UUID", actual, options,
            mount or sample(), export or sample(), sample(dev=1), 1000)

    def test_valid_snapshot(self):
        result = self.verdict()
        self.assertTrue(result["ok"])
        self.assertTrue(result["snapshot_only"])
        self.assertFalse(result["writes_performed"])

    def test_wrong_uuid(self):
        self.assertFalse(self.verdict(actual="OTHER")["ok"])

    def test_read_only(self):
        self.assertFalse(self.verdict(options="ro,nodev,nosuid,noexec")["ok"])

    def test_missing_noexec(self):
        self.assertFalse(self.verdict(options="rw,nodev,nosuid")["ok"])

    def test_world_writable(self):
        self.assertFalse(self.verdict(export=sample(mode=0o40777))["ok"])

    def test_wrong_owner(self):
        self.assertFalse(self.verdict(export=sample(uid=2000))["ok"])

    def test_nested_other_filesystem(self):
        self.assertFalse(self.verdict(export=sample(dev=8))["ok"])

    def test_root_fallback(self):
        self.assertFalse(self.verdict(mount=sample(dev=1), export=sample(dev=1))["ok"])

    def test_relative_path(self):
        with self.assertRaises(ValueError):
            mount_guard._directory("relative")

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d).resolve()
            try:
                (p / "alias").symlink_to(p, target_is_directory=True)
            except OSError:
                self.skipTest("symlink unavailable")
            with self.assertRaises(ValueError):
                mount_guard._directory(str(p / "alias"))

    def test_unsupported_platform(self):
        with patch("ucli.mount_guard.platform.system", return_value="Other"):
            with self.assertRaises(ValueError):
                mount_guard.check("/mount", "TEST-UUID", "/mount/export")

    def test_invalid_uuid(self):
        with patch("ucli.mount_guard.platform.system", return_value="Linux"):
            with self.assertRaises(ValueError):
                mount_guard.check("/mount", "bad value", "/mount/export")

    def test_missing_mount(self):
        with patch("ucli.mount_guard._query", return_value='{"filesystems":[]}'):
            with self.assertRaises(ValueError):
                mount_guard._record("/mount")

    def test_bind_subtree_rejected(self):
        with patch("ucli.mount_guard._query", return_value='{"filesystems":[{"target":"/mount","fsroot":"/sub","options":"rw"}]}'):
            with self.assertRaises(ValueError):
                mount_guard._record("/mount")
