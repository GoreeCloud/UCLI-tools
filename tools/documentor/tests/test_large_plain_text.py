"""Synthetic large-document and CRLF workspace regressions; no private data."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from documentor import cloud, formats
from documentor.cli import dispatch
from documentor.formats import DocumentError
from documentor.workspace import Workspace


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def synthetic(size, ending="\n"):
    """Exactly size bytes of ASCII Markdown with one unique anchor."""
    head = "# Synthetic" + ending + ending + "UNIQUE-ANCHOR" + ending
    line = "- synthetic filler row" + ending
    body = line * ((size - len(head)) // len(line))
    return head + body + "z" * (size - len(head) - len(body))


class LargePlainText(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ws = Workspace(self.root)

    def tearDown(self):
        self.ws.close()
        self.tmp.cleanup()

    def put(self, name, text):
        raw = text.encode("utf-8")
        path = self.root / name
        path.write_bytes(raw)
        path.chmod(0o600)
        return path, raw, sha(raw)

    def test_reported_size_patch_crosses_previous_ceiling(self):
        text = synthetic(523111)
        path, raw, revision = self.put("large.md", text)
        edits = [{"old": "UNIQUE-ANCHOR", "new": "UNIQUE-ANCHOR\n" + "added row\n" * 200}]
        preview = self.ws.patch("large.md", revision, edits, dry_run=True)
        self.assertEqual(path.read_bytes(), raw)
        result = self.ws.patch("large.md", revision, edits)
        after = path.read_bytes()
        self.assertGreater(len(after), formats.MAX_TEXT)
        self.assertEqual(result["revision"], preview["revision"])
        self.assertEqual(sha(after), result["revision"])
        # Every byte outside the reviewed anchor is unchanged.
        before, _, tail = raw.partition(b"UNIQUE-ANCHOR")
        self.assertTrue(after.startswith(before))
        self.assertTrue(after.endswith(tail))
        with self.assertRaisesRegex(DocumentError, "revision conflict"):
            self.ws.patch("large.md", revision, edits)
        self.assertEqual(path.read_bytes(), after)

    def test_upper_bound_fails_closed_without_writing(self):
        text = synthetic(formats.MAX_PLAIN)
        path, raw, revision = self.put("full.md", text)
        self.assertEqual(self.ws.read("full.md")["revision"], revision)
        for operation in (lambda: self.ws.append("full.md", revision, "x"),
                          lambda: self.ws.replace("full.md", revision, "UNIQUE-ANCHOR", "UNIQUE-ANCHOR!"),
                          lambda: self.ws.patch("full.md", revision, [{"old": "UNIQUE-ANCHOR", "new": "UNIQUE-ANCHOR!"}])):
            with self.assertRaisesRegex(DocumentError, "exceeds limit"):
                operation()
            self.assertEqual(path.read_bytes(), raw)
        self.put("over.md", synthetic(formats.MAX_PLAIN + 1))
        with self.assertRaisesRegex(DocumentError, "exceeds limit"):
            self.ws.read("over.md")

    def test_fragments_creation_and_rendering_keep_the_smaller_bound(self):
        text = synthetic(formats.MAX_TEXT + 1)
        _, raw, revision = self.put("large.md", text)
        big = "y" * (formats.MAX_TEXT + 1)
        with self.assertRaises(DocumentError):
            self.ws.append("large.md", revision, big)
        with self.assertRaises(DocumentError):
            self.ws.patch("large.md", revision, [{"old": "UNIQUE-ANCHOR", "new": big}])
        with self.assertRaises(DocumentError):
            self.ws.create("new.md", big)
        for target in ("out.txt", "out.html", "out.docx", "out.rtf", "out.epub"):
            with self.assertRaises(DocumentError):
                self.ws.export("large.md", target, revision)
            self.assertFalse((self.root / target).exists())

    def test_mcp_pages_cover_a_large_document(self):
        text = synthetic(600000)
        _, _, revision = self.put("large.md", text)
        pieces, offset = [], 0
        while offset is not None:
            args = {"path": "large.md", "offset": offset}
            if offset:
                args["expected"] = revision
            page = dispatch(self.ws, "document_read", args, False, {"large.md"})
            self.assertLessEqual(len(page["text"]), 16384)
            pieces.append(page["text"])
            offset = page["next_offset"]
        self.assertEqual("".join(pieces), text)

    def test_local_crlf_bom_and_mixed_bytes_are_preserved(self):
        for text in ("\ufeff# a\r\nold\r\nrest\r\n", "# a\nold\r\nrest\n", "# a\nold\nrest\n"):
            with self.subTest(text=text):
                path, raw, revision = self.put("a.md", text)
                self.assertEqual(self.ws.read("a.md")["text"], text)
                self.ws.replace("a.md", revision, "old", "new")
                self.assertEqual(path.read_bytes(), raw.replace(b"old", b"new"))

    def test_lone_cr_and_controls_are_refused(self):
        for bad in ("a\rb", "a\r", "a\r\r\n", "a\x00", "a\x0b", "a\x1f", "a\ufffe"):
            with self.subTest(bad=bad):
                self.put("bad.md", bad)
                with self.assertRaises(DocumentError):
                    self.ws.read("bad.md")
                path, raw, revision = self.put("good.md", "old\r\n")
                with self.assertRaises(DocumentError):
                    self.ws.replace("good.md", revision, "old", bad)
                self.assertEqual(path.read_bytes(), raw)
        # An edit may not split an existing CRLF pair.
        path, raw, revision = self.put("good.md", "one\r\ntwo\r\n")
        with self.assertRaises(DocumentError):
            self.ws.replace("good.md", revision, "\ntwo", "two")
        self.assertEqual(path.read_bytes(), raw)

    def test_crlf_anchor_hint_and_mixed_ending_notice(self):
        path, raw, revision = self.put("a.md", "one\r\ntwo\r\n")
        with self.assertRaisesRegex(DocumentError, "uses CRLF"):
            self.ws.replace("a.md", revision, "one\ntwo", "x")
        self.assertEqual(path.read_bytes(), raw)
        notice = self.ws.replace("a.md", revision, "one", "one\nmore", dry_run=True)
        self.assertTrue(notice["introduces_mixed_line_endings"])
        clean = self.ws.replace("a.md", revision, "one", "one\r\nmore", dry_run=True)
        self.assertNotIn("introduces_mixed_line_endings", clean)

    def test_other_formats_stay_strict(self):
        for ext in (".docx", ".odt"):
            with self.assertRaises(DocumentError):
                formats.render(ext, "a\r\nb")
        revision = self.ws.create("a.docx", "one\ntwo")["revision"]
        with self.assertRaises(DocumentError):
            self.ws.replace("a.docx", revision, "one", "one\r\n")
        self.assertEqual(sha((self.root / "a.docx").read_bytes()), revision)

    def test_history_restores_a_large_document(self):
        self.ws.close()
        self.ws = Workspace(self.root, history_enabled=True)
        path, raw, revision = self.put("large.md", synthetic(700000, "\r\n"))
        changed = self.ws.replace("large.md", revision, "UNIQUE-ANCHOR", "CHANGED")
        self.ws.restore("large.md", changed["revision"], revision)
        self.assertEqual(path.read_bytes(), raw)


class HelperFrames(unittest.TestCase):
    def test_unicode_line_separators_do_not_split_frames(self):
        """The helper prints raw non-ASCII JSON, one frame per LF."""
        text = "a\u2028b\u2029c\x85d"
        rows = [{"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2025-06-18", "capabilities": {},
                 "serverInfo": {"name": "goreecloud-opencloud-owner-local"}}},
                {"jsonrpc": "2.0", "id": 2, "result": {"content": [
                    {"type": "text", "text": json.dumps({"text": text}, ensure_ascii=False)}]}}]
        reply = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
        with patch("documentor.cloud.helper_check", return_value="/synthetic/helper"), \
                patch("documentor.cloud.exchange", return_value=reply):
            self.assertEqual(cloud.call("/synthetic/helper", "a.md", "opencloud_read", {"path": "a.md"}), {"text": text})
        for broken in (reply + "\n", "\n" + reply, reply + reply):
            with patch("documentor.cloud.helper_check", return_value="/synthetic/helper"), \
                    patch("documentor.cloud.exchange", return_value=broken):
                with self.assertRaises(DocumentError):
                    cloud.call("/synthetic/helper", "a.md", "opencloud_read", {"path": "a.md"})


if __name__ == "__main__":
    unittest.main()
