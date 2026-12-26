import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ucli import data, linkcheck, textcheck, timezones, treecheck
from ucli.cli import main


class Case(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def put(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def link(self, target, name):
        try:
            os.symlink(target, self.root / name, target_is_directory=Path(target).is_dir())
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links unavailable")

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()


class SecretScanTests(Case):
    # Assembled at run time so this file never holds a token-shaped string.
    SAMPLES = {"private-key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "github-token": "gh" + "p_" + "aB3" * 12,
               "gitlab-token": "glp" + "at-" + "aB3-" * 5, "aws-access-key": "AK" + "IA" + "ABCD2345" * 2,
               "google-api-key": "AI" + "za" + "aB3_x" * 7, "slack-token": "xo" + "xb-" + "12345-aBcDe",
               "stripe-key": "sk" + "_live_" + "aB3d" * 5, "npm-token": "np" + "m_" + "aB3d" * 9,
               "anthropic-key": "sk-" + "ant-" + "aB3d" * 6,
               "json-web-token": "ey" + "JhbGciOiJIUzI1NiJ9" + ".ey" + "JzdWIiOiIxMjM0In0" + "." + "aB3dE5fG7h",
               "password-in-url": "postgres://" + "app:" + "Tr0ub4dor" + "@db.internal/x",
               "assigned-secret": 'DB_PASS' + 'WORD = "' + 'Tr0ub4dor&3"'}

    def test_every_kind_is_found_without_its_value(self):
        self.assertEqual(set(self.SAMPLES), {kind for kind, _, _ in treecheck.SECRETS})
        for kind, sample in self.SAMPLES.items():
            with self.subTest(kind=kind):
                path = self.put("notes/a.txt", "first\nsecond " + sample + " end\n")
                code, out, _ = self.cli("file", "secret-scan", self.root)
                rows = json.loads(out)["findings"]
                self.assertEqual(code, 1)
                self.assertIn({"file": "notes/a.txt", "line": 2, "kind": kind, "certainty":
                               "possible" if kind in ("password-in-url", "assigned-secret") else "likely"}, rows)
                self.assertNotIn(sample, out)
                self.assertNotIn("Tr0ub4dor", out)
                path.unlink()

    def test_common_secret_names(self):
        for name in ("clientSecret", '"api_key"', "AUTH_TOKEN", "secret-key"):
            with self.subTest(name=name):
                self.put("c.txt", name + ": '" + "q7Rt" * 4 + "x9'")
                self.assertEqual(treecheck.secret_scan(self.root)["findings"][0]["kind"], "assigned-secret")

    def test_placeholders_and_plain_text_pass(self):
        self.put("a.md", 'password = "changeme"\ntoken: "${TOKEN_VALUE}"\nsecret="aaaaaaaaaa"\n"password": "Password"\ntoken="synthetic-1"\n'
                         "https://user:<password>@host/ and https://example.org/a:b@c\nThe password is long.\n")
        result = treecheck.secret_scan(self.root)
        self.assertTrue(result["ok"], result["findings"])

    def test_skips_are_reported_and_large_files_are_not_a_pass(self):
        self.put(".git/config", self.SAMPLES["github-token"])
        self.put("image.bin", b"\0" + self.SAMPLES["github-token"].encode())
        result = treecheck.secret_scan(self.root)
        self.assertEqual((result["ok"], result["binary_files_skipped"], result["git_history_scanned"]), (True, 1, False))
        self.put("large.txt", "x" * (treecheck.SCAN_FILE + 1))
        result = treecheck.secret_scan(self.root)
        self.assertEqual((result["ok"], result["large_files_skipped"]), (False, 1))

    def test_output_is_bounded_but_total_is_exact(self):
        self.put("a.txt", (self.SAMPLES["github-token"] + "\n") * (treecheck.SHOWN + 5))
        result = treecheck.secret_scan(self.root)
        self.assertEqual((len(result["findings"]), result["findings_total"]), (treecheck.SHOWN, treecheck.SHOWN + 5))

    def test_hostile_long_lines_finish(self):
        for text in ("a" * 400000, "a-" * 200000, "ey" + "J" * 400000, "x://" + "a:" * 200000, 'token="' * 60000):
            self.put("a.txt", text)
            treecheck.secret_scan(self.root)


class TreeTests(Case):
    def test_same_and_different_folders(self):
        for side in ("l", "r"):
            self.put(side + "/same.txt", "same")
            self.put(side + "/sub/x.txt", "aaaa")
        self.assertTrue(treecheck.tree_compare(self.root / "l", self.root / "r")["ok"])
        self.put("r/sub/x.txt", "bbbb")
        self.put("l/old.txt", "1")
        self.put("r/new.txt", "1")
        result = treecheck.tree_compare(self.root / "l", self.root / "r")
        self.assertEqual((result["ok"], result["same"], result["changed"], result["only_left"], result["only_right"]),
                         (False, 1, ["sub/x.txt"], ["old.txt"], ["new.txt"]))
        with self.assertRaises((OSError, ValueError)):
            treecheck.tree_compare(self.root / "l", self.root / "missing")

    def test_compare_budget(self):
        self.put("l/a", "1234")
        self.put("r/a", "1234")
        with mock.patch.object(treecheck, "COMPARE_LIMIT", 7), self.assertRaises(ValueError):
            treecheck.tree_compare(self.root / "l", self.root / "r")

    def sums(self, *rows, end="\n"):
        return self.put("SHA256SUMS", end.join(f"{h}  {n}" for h, n in rows) + end)

    def test_sums(self):
        good = hashlib.sha256(b"data").hexdigest()
        self.put("a b.bin", "data")
        self.put("sub/c.bin", "data")
        rows = ((good, "a b.bin"), (good.upper(), "./sub/c.bin"))
        for end in ("\n", "\r\n"):
            self.assertEqual(treecheck.verify_sums(self.sums(*rows, end=end))["verified"], 2)
        self.put("a b.bin", "date")
        result = treecheck.verify_sums(self.sums(*rows, (good, "gone.bin")))
        self.assertEqual((result["ok"], result["verified"], result["failed"], result["missing"]),
                         (False, 1, ["a b.bin"], ["gone.bin"]))

    def test_bad_sums_files_are_refused(self):
        good = "0" * 64
        for text in ("", "\n", "nonsense\n", good + " one-space\n", good + "  ../up\n", good + "  /etc/hosts\n",
                     good + "  a//b\n", good + "  C:/x\n", good + "  a\\b\n", f"{good}  a\n{good}  ./a\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                treecheck.verify_sums(self.put("SHA256SUMS", text))

    def test_sums_do_not_follow_links(self):
        outside = self.put("outside/x", "data").parent
        (self.root / "in").mkdir()
        self.link(outside, "in/sub")
        path = self.put("in/SHA256SUMS", hashlib.sha256(b"data").hexdigest() + "  sub/x\n")
        self.assertEqual(treecheck.verify_sums(path)["failed"], ["sub/x"])


class LinkTests(Case):
    def test_links(self):
        self.put("docs/b (1).md", "# B")
        self.put("docs/two words.md", "# C")
        self.put("pic.png", b"\0")
        self.put("docs/a.md", "\n".join((
            "[ok](b%20(1).md) [title](two%20words.md \"T\") [angle](<two words.md>) ![p](../pic.png)",
            "[web](https://example.org/x) [mail](mailto:a@example.org) [head](#top) [abs](/etc/x) [part](a.md#x)",
            "`[code](gone1.md)` text", "```", "[fenced](gone2.md)", "```",
            "[bad](gone.md)", "[up](../../secret.md)", "", "[ref]: missing/ref.md", "[dir](../docs/)")))
        result = linkcheck.links(self.root)
        self.assertEqual([(f["line"], f["target"], f["problem"]) for f in result["findings"]],
                         [(7, "gone.md", "missing"), (10, "missing/ref.md", "missing")])
        self.assertEqual((result["external_skipped"], result["headings_skipped"], result["absolute_skipped"],
                          result["outside_skipped"], result["links_checked"], result["ok"]), (2, 1, 1, 1, 8, False))

    def test_unclosed_fence_and_nested_fence(self):
        self.put("a.md", "````\n```\n[x](gone.md)\n````\n[y](gone.md)\n~~~\n[z](gone.md)\n")
        self.assertEqual([f["line"] for f in linkcheck.links(self.root)["findings"]], [5])

    def test_clean_folder_and_no_documents(self):
        self.put("a.md", "[self](a.md)")
        self.assertEqual(self.cli("wiki", "links", self.root)[0], 0)
        (self.root / "a.md").unlink()
        self.assertEqual(self.cli("wiki", "links", self.root)[0:2], (1, ""))

    def test_unreadable_document_is_not_a_pass(self):
        self.put("bad.md", b"\xff\xfe\x00")
        with self.assertRaisesRegex(ValueError, "bad.md"):
            linkcheck.links(self.root)

    def test_hostile_text_finishes(self):
        for text in ("](" * 100000, "[" * 200000, "`" * 200000, "`a" * 100000, "](a" + "(" * 200000, "](x \"" * 50000):
            self.put("a.md", text)
            linkcheck.links(self.root)


class DataTests(Case):
    def test_csv(self):
        path = self.put("a.csv", '\ufeffname,note\r\nAda,"one, two"\r\nBo,"line\r\nbreak"\r\n')
        self.assertEqual((data.csv_check(path)["ok"], data.csv_check(path)["rows"]), (True, 2))
        self.assertEqual(data.csv_to_json(path)[1], {"name": "Bo", "note": "line\r\nbreak"})
        self.assertEqual(data.csv_check(self.put("b.csv", "a;b;c,d\n1;2;3\n"))["delimiter"], ";")
        self.assertEqual(data.csv_check(self.put("c.csv", "only\n1\n"))["columns"], 1)

    def test_csv_values_stay_text(self):
        self.assertEqual(data.csv_to_json(self.put("a.csv", "id,n\n007,1e5\n")), [{"id": "007", "n": "1e5"}])

    def test_csv_problems(self):
        path = self.put("a.csv", "a,b,b,\n1,2,3,4\n1,2\n")
        result = data.csv_check(path)
        self.assertEqual((result["ok"], result["uneven_row_lines"], result["blank_headers"], result["repeated_headers"]),
                         (False, [3], 1, 1))
        with self.assertRaises(ValueError):
            data.csv_to_json(path)
        for text in ("", " \n", 'a,b\n"open,1\n', 'a,b\n"x"y,1\n'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                data.csv_check(self.put("bad.csv", text))

    def test_jsonl(self):
        self.assertEqual(data.jsonl_check(self.put("a.jsonl", '{"a":1}\n\n[2]\n')),
                         {"ok": True, "records": 2, "blank_lines": 1, "invalid_total": 0, "invalid_lines": []})
        result = data.jsonl_check(self.put("b.jsonl", '{"a":1}\n{bad}\nNaN\n' + "[" * 100000))
        self.assertEqual((result["ok"], result["invalid_lines"]), (False, [2, 3, 4]))
        with self.assertRaises(ValueError):
            data.jsonl_check(self.put("c.jsonl", "\n"))

    def test_toml(self):
        path = self.put("a.toml", "x = 1\n[t]\ny = 2\n")
        if sys.version_info >= (3, 11):
            self.assertEqual(data.toml_check(path), {"valid": True, "top_level_keys": 2})
        with self.assertRaises(ValueError):
            data.toml_check(self.put("b.toml", "x = \n"))


class TextTests(Case):
    def test_diff(self):
        a, b = self.put("a", "one\ntwo\n"), self.put("b", "one\n--- three\n")
        result = textcheck.diff(a, b)
        self.assertEqual((result["identical"], result["added"], result["removed"]), (False, 1, 1))
        self.assertIn("---- three", textcheck.diff(b, a)["diff"])
        self.assertEqual(textcheck.diff(b, a)["removed"], 1)
        same = textcheck.diff(a, a)
        self.assertEqual((same["identical"], same["diff"], same["added"]), (True, [], 0))
        self.assertTrue(textcheck.diff(a, self.put("c", "one\r\ntwo\r\n"))["only_line_endings_differ"])
        with self.assertRaises(ValueError):
            textcheck.diff(a, self.put("d", "x\n" * (textcheck.MAX_LINES + 1)))

    def test_hidden_characters(self):
        self.assertTrue(textcheck.hidden_check(self.put("a", "\ufeffok\ttab\r\nnaïve 世界 é\n"))["ok"])
        result = textcheck.hidden_check(self.put("b", "ab\u202ec\nx\u200by\x07\rz"))
        self.assertEqual([(f["line"], f["column"], f["code"], f["kind"]) for f in result["findings"]],
                         [(1, 3, "U+202E", "text-direction"), (2, 2, "U+200B", "invisible"),
                          (2, 4, "U+0007", "control"), (2, 5, "U+000D", "control")])
        self.assertEqual(self.cli("text", "hidden-check", self.root / "b")[0], 1)


class TimeTests(Case):
    def test_utc_and_offsets(self):
        for value in ("2026-12-23T03:35:00Z", "2026-12-22T21:35:00-06:00", "1797996900"):
            self.assertEqual(timezones.convert(value, "UTC")["utc"], "2026-12-23T03:35:00+00:00")

    def test_named_zone(self):
        try:
            winter = timezones.convert("2026-12-23T03:35:00Z", "America/Chicago")
        except ValueError:
            self.skipTest("no local zone data")
        self.assertEqual((winter["local"], winter["abbreviation"], winter["weekday"]),
                         ("2026-12-22T21:35:00-06:00", "CST", "Tuesday"))
        self.assertEqual(timezones.convert("2026-07-01T12:00:00Z", "America/Chicago")["abbreviation"], "CDT")

    def test_refusals(self):
        for value, zone in (("2026-12-23T03:35:00", "UTC"), ("tomorrow", "UTC"), ("2026-12-23T03:35:00Z", "Mars/Base"),
                            ("2026-12-23T03:35:00Z", "../../etc/passwd"), ("2026-12-23T03:35:00Z", ""),
                            ("0001-01-01T00:00:00+14:00", "UTC")):
            with self.subTest(value=value, zone=zone):
                code, out, err = self.cli("time", "convert", value, zone)
                self.assertEqual((code, out), (1, ""))
                self.assertTrue(re.match("ucli: ", err))


class ReadOnlyTests(Case):
    def test_commands_change_nothing(self):
        text = self.put("a.md", "[x](gone.md)\n")
        table = self.put("a.csv", "a,b\n1,2\n")
        sums = self.put("SHA256SUMS", "0" * 64 + "  a.md\n")
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*")}
        for args in (("file", "secret-scan", self.root), ("file", "tree-compare", self.root, self.root),
                     ("file", "verify-sums", sums), ("wiki", "links", self.root), ("text", "diff", text, table),
                     ("text", "hidden-check", text), ("data", "csv-check", table), ("data", "csv-to-json", table),
                     ("data", "jsonl-check", table), ("data", "toml-check", table)):
            self.cli(*args)
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.root.rglob("*")}, before)


if __name__ == "__main__":
    unittest.main()
