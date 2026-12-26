import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ucli import repo_history
from ucli.cli import main

# Assembled at run time so this file never holds a token-shaped string.
TOKEN = "gh" + "p_" + "aB3" * 12
OTHER = "AK" + "IA" + "ABCD2345" * 2


@unittest.skipUnless(sys.platform == "linux" and os.path.exists(repo_history.GIT), "needs Linux and Git")
class RepoHistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.repo = self.base / "repo"
        self.git("init", "-q", "-b", "main", str(self.repo), at=self.base)
        self.commit("start", {"README.md": "hello\n"})

    def git(self, *args, at=None):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.base), "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1"}
        for role in ("AUTHOR", "COMMITTER"):
            env.update({f"GIT_{role}_NAME": "Test", f"GIT_{role}_EMAIL": "test@example.invalid"})
        return subprocess.run(["git", *args], cwd=at or self.repo, env=env, check=True, capture_output=True,
                              text=True).stdout.strip()

    def commit(self, message, files=(), remove=()):
        for name, content in dict(files).items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content if isinstance(content, bytes) else content.encode())
        for name in remove:
            (self.repo / name).unlink()
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def scan(self, path=None):
        return repo_history.secret_history(path or self.repo)

    def test_clean_repository(self):
        result = self.scan()
        self.assertEqual((result["ok"], result["findings_total"], result["commits"], result["file_versions_scanned"]),
                         (True, 0, 1, 1))

    def test_deleted_secret_is_found_without_its_value(self):
        self.commit("add", {"conf/a b.txt": "one\nkey " + TOKEN + "\n"})
        self.commit("edit", {"conf/a b.txt": "one\ntwo\nkey " + TOKEN + "\n"})
        self.commit("clean", remove=["conf/a b.txt"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["repo", "secret-history", str(self.repo)])
        result = json.loads(out.getvalue())
        self.assertEqual((code, result["ok"], result["likely_total"]), (1, False, 1))
        row = result["findings"][0]
        self.assertEqual((row["file"], row["kind"], row["certainty"], row["versions"], row["in_current_files"]),
                         ("conf/a b.txt", "github-token", "likely", 2, False))
        self.assertNotIn(TOKEN, out.getvalue())
        self.assertIn(TOKEN, self.git("cat-file", "blob", row["object"]))

    def test_current_other_branch_tag_and_message(self):
        self.commit("now", {"live.txt": TOKEN})
        self.git("checkout", "-q", "-b", "side")
        self.commit("side", {"side.txt": OTHER})
        self.git("checkout", "-q", "main")
        self.commit("oops " + OTHER)
        self.git("tag", "-a", "v1", "-m", "note " + TOKEN)
        rows = {(r["file"], r["kind"]): r["in_current_files"] for r in self.scan()["findings"]}
        self.assertEqual(rows, {("live.txt", "github-token"): True, ("side.txt", "aws-access-key"): False,
                                (None, "aws-access-key"): False, (None, "github-token"): False})

    def test_binary_and_large_versions(self):
        self.commit("bin", {"a.bin": b"\0" + TOKEN.encode()})
        self.assertEqual((self.scan()["ok"], self.scan()["binary_versions_skipped"]), (True, 1))
        self.commit("big", {"b.txt": "x" * (repo_history.SCAN_FILE + 1)})
        self.assertEqual((self.scan()["ok"], self.scan()["large_versions_skipped"]), (False, 1))

    def test_bare_mirror(self):
        self.commit("add", {"a.txt": TOKEN})
        self.git("clone", "-q", "--mirror", str(self.repo), str(self.base / "m.git"), at=self.base)
        self.assertEqual(self.scan(self.base / "m.git")["likely_total"], 1)
        self.git("symbolic-ref", "HEAD", "refs/heads/none", at=self.base / "m.git")
        self.assertIsNone(self.scan(self.base / "m.git")["findings"][0]["in_current_files"])

    def test_incomplete_or_wrong_folders_are_refused(self):
        self.commit("two", {"a.txt": "2"})
        self.git("clone", "-q", "--depth", "1", self.repo.as_uri(), str(self.base / "shallow"), at=self.base)
        self.git("worktree", "add", "-q", str(self.base / "tree"), "-b", "wt")
        self.git("init", "-q", str(self.base / "empty"), at=self.base)
        (self.base / "plain").mkdir()
        (self.base / "link").symlink_to(self.repo)
        for name in ("shallow", "tree", "empty", "plain", "link", "missing"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.scan(self.base / name)
        (self.repo / ".git/objects/pack/pack-x.promisor").write_text("")
        with self.assertRaisesRegex(ValueError, "partial clone"):
            self.scan()

    def test_missing_or_damaged_object_is_not_a_pass(self):
        name = self.git("rev-parse", "HEAD:README.md")
        path = self.repo / ".git/objects" / name[:2] / name[2:]
        data = path.read_bytes()
        path.chmod(0o600)
        path.write_bytes(data[:4] + b"damage")
        with self.assertRaises(ValueError):
            self.scan()
        path.unlink()
        with self.assertRaises(ValueError):
            self.scan()

    def test_repository_settings_cannot_run_programs(self):
        mark = self.base / "ran"
        tool = self.base / "tool"
        tool.write_text(f"#!/bin/sh\ntouch '{mark}'\ncat\n")
        tool.chmod(0o755)
        for key in ("core.fsmonitor", "core.pager", "core.editor", "core.sshCommand", "core.alternateRefsCommand",
                    "diff.external", "diff.x.textconv", "filter.x.smudge", "filter.x.clean", "credential.helper",
                    "gpg.program", "pager.cat-file", "pager.rev-list", "uploadpack.packObjectsHook"):
            self.git("config", key, str(tool))
        self.git("config", "alias.cat-file", "!" + str(tool))
        self.git("config", "remote.origin.url", "ext::" + str(tool))
        self.git("config", "remote.origin.promisor", "true")
        (self.repo / ".git/info/attributes").write_text("* diff=x filter=x\n")
        for hook in ("post-checkout", "pre-commit", "reference-transaction"):
            (self.repo / ".git/hooks").mkdir(exist_ok=True)
            (self.repo / ".git/hooks" / hook).write_bytes(tool.read_bytes())
            (self.repo / ".git/hooks" / hook).chmod(0o755)
        mark.unlink(missing_ok=True)
        self.assertTrue(self.scan()["ok"])
        name = self.git("-c", "core.fsmonitor=false", "-c", "remote.origin.promisor=false", "rev-parse", "HEAD:README.md")
        mark.unlink(missing_ok=True)
        (self.repo / ".git/objects" / name[:2] / name[2:]).unlink()
        with self.assertRaises(ValueError):
            self.scan()
        self.assertFalse(mark.exists())

    def test_limits_refuse_instead_of_truncating(self):
        for name, value in (("MAX_OBJECTS", 2), ("MAX_BYTES", 10)):
            with self.subTest(name=name), mock.patch.object(repo_history, name, value), self.assertRaises(ValueError):
                self.scan()

    def test_time_limit_is_not_a_pass(self):
        with mock.patch.object(repo_history, "TIMEOUT", 0), self.assertRaises(ValueError):
            self.scan()

    def test_repository_is_unchanged(self):
        self.commit("add", {"a.txt": TOKEN})

        def state():
            return sorted((str(p), p.lstat().st_size, p.lstat().st_mtime_ns) for p in self.repo.rglob("*"))

        before = state()
        self.scan()
        self.assertEqual(state(), before)


class UnsupportedPlatformTests(unittest.TestCase):
    def test_other_platforms_refuse(self):
        with mock.patch.object(repo_history.sys, "platform", "other"), self.assertRaises(ValueError):
            repo_history.secret_history(".")


if __name__ == "__main__":
    unittest.main()
