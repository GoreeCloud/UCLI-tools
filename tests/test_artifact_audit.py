import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ucli import artifact_audit
from ucli.artifact_audit import audit
from ucli.cli import main


class ArtifactAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve() / "Artifacts"
        self.root.mkdir()
        for name in ("Android", "Linux", "Web"):
            (self.root / name).mkdir()
        self.fill("Linux/Sample Tool", 3)
        self.fill("Web/sample-ui", 2)

    def fill(self, folder, count, prefix="build"):
        path = self.root / folder
        path.mkdir(parents=True, exist_ok=True)
        for number in range(count):
            (path / f"{prefix}-{number}.bin").write_bytes(b"x")

    def codes(self):
        return [(f["code"], f["platform"], f["product"], f["count"]) for f in audit(self.root)["findings"]]

    def link(self, target, name):
        try:
            os.symlink(target, name, target_is_directory=Path(target).is_dir())
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")

    def test_compliant_tree(self):
        result = audit(self.root)
        self.assertTrue(result["ok"])
        self.assertEqual(result["findings"], [])
        self.assertEqual([(p["platform"], p["product"], p["files"], p["over_by"]) for p in result["products"]],
                         [("Linux", "Sample Tool", 3, 0), ("Web", "sample-ui", 2, 0)])
        self.assertFalse(result["changes_made"])

    def test_fourth_file_is_reported(self):
        self.fill("Linux/Sample Tool", 1, "extra")
        self.assertEqual(self.codes(), [("over-limit", "Linux", "Sample Tool", 1)])

    def test_sidecar_and_hidden_files_count(self):
        (self.root / "Linux/Sample Tool/build-0.bin.sha256").write_text("x")
        (self.root / "Linux/Sample Tool/.hidden").write_text("x")
        self.assertEqual(self.codes(), [("over-limit", "Linux", "Sample Tool", 2)])

    def test_files_in_subfolders_count(self):
        self.fill("Web/sample-ui/1.0.0", 1)
        self.fill("Web/sample-ui/1.0.0/evidence", 1)
        self.assertEqual(self.codes(), [("over-limit", "Web", "sample-ui", 1),
                                        ("nested-folder", "Web", "sample-ui", 2)])

    def test_loose_files_and_unknown_platform(self):
        (self.root / "stray.zip").write_text("x")
        (self.root / "Android/stray.apk").write_text("x")
        self.fill("Linux-old/tool", 1)
        self.assertEqual(self.codes(), [("loose-entry", None, None, 1),
                                        ("loose-entry", "Android", None, 1),
                                        ("unknown-platform", "Linux-old", None, 1)])

    def test_link_is_reported_and_not_followed(self):
        outside = self.root.parent / "outside"
        outside.mkdir()
        for number in range(5):
            (outside / str(number)).write_text("x")
        self.link(outside, self.root / "Web/sample-ui/link")
        self.assertEqual(self.codes(), [("unsupported-entry", "Web", "sample-ui", 1)])

    def test_linked_root_refused(self):
        link = self.root.parent / "alias"
        self.link(self.root, link)
        with self.assertRaises(ValueError):
            audit(link)

    def test_missing_empty_or_wrong_folder_is_never_compliant(self):
        empty = self.root.parent / "empty"
        (empty / "Linux").mkdir(parents=True)
        wrong = self.root.parent / "wrong"
        (wrong / "Pictures/2026").mkdir(parents=True)
        for path in (self.root.parent / "missing", empty, wrong, self.root / "Web/sample-ui/build-0.bin"):
            with self.subTest(path=path.name), self.assertRaises((OSError, ValueError)):
                audit(path)
        with self.assertRaises(ValueError):
            audit("Artifacts")

    def test_unreadable_folder_is_never_compliant(self):
        real = os.scandir

        def broken(path):
            if Path(path).name == "Sample Tool":
                raise OSError("synthetic storage failure")
            return real(path)

        with mock.patch.object(artifact_audit.os, "scandir", broken), self.assertRaises(OSError):
            audit(self.root)

    def test_bounds_refuse_instead_of_truncating(self):
        with mock.patch.object(artifact_audit, "MAX_ENTRIES", 6), self.assertRaises(ValueError):
            audit(self.root)
        self.fill("Web/sample-ui/a/b", 1)
        with mock.patch.object(artifact_audit, "MAX_DEPTH", 2), self.assertRaises(ValueError):
            audit(self.root)

    def test_tree_is_unchanged(self):
        self.fill("Linux/Sample Tool", 2, "extra")

        def state():
            return sorted((str(p.relative_to(self.root)), p.stat().st_size, p.stat().st_mtime_ns)
                          for p in self.root.rglob("*"))

        before = state()
        audit(self.root)
        self.assertEqual(state(), before)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["artifact", "audit", *args])
        return code, out.getvalue(), err.getvalue()

    def test_cli_exit_codes_and_output(self):
        code, out, _ = self.run_cli(str(self.root))
        self.assertEqual((code, json.loads(out)["ok"]), (0, True))
        self.fill("Linux/Sample Tool", 1, "private-name")
        code, out, _ = self.run_cli(str(self.root))
        self.assertEqual((code, json.loads(out)["ok"]), (3, False))
        self.assertNotIn("private-name", out)
        code, out, err = self.run_cli(str(self.root.parent / "missing"))
        self.assertEqual((code, out), (1, ""))
        self.assertTrue(err.startswith("ucli: "))

    def test_cli_has_no_apply_option(self):
        with self.assertRaises(SystemExit):
            self.run_cli(str(self.root), "--apply")


if __name__ == "__main__":
    unittest.main()
