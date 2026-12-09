"""Synthetic CRLF bridge regression tests; no provider or credentials."""
import hashlib
import unittest
from unittest.mock import patch

from documentor import cloud, formats


PATH = "example.md"


class FakeAdapter:
    def __init__(self, text, paged=False):
        self.text = text
        self.paged = paged
        self.writes = 0
        self.etag = '"original"'

    def metadata(self):
        raw = self.text.encode("utf-8")
        return {"sha256": hashlib.sha256(raw).hexdigest(),
                "size": len(raw), "etag": self.etag, "file_id": "synthetic"}

    def __call__(self, helper, path, name, args, writable=False):
        assert path == PATH
        meta = self.metadata()
        if name == "opencloud_read":
            if self.paged:
                raise formats.DocumentError("synthetic full read limit")
            return {**meta, "text": self.text}
        if name == "opencloud_stat":
            return {**meta, "characters": len(self.text)}
        if name == "opencloud_read_page":
            assert args["etag"] == self.etag
            assert args["file_id"] == "synthetic"
            offset = int(args["offset"])
            end = min(offset + cloud.PAGE, len(self.text))
            return {**meta, "characters": len(self.text),
                    "offset": offset, "next_offset": end if end < len(self.text) else None,
                    "text": self.text[offset:end]}
        if name == "opencloud_patch_text":
            assert writable and args["etag"] == self.etag
            assert args["file_id"] == "synthetic"
            start, end = int(args["start"]), int(args["end"])
            self.text = self.text[:start] + args["text"] + self.text[end:]
            self.etag = '"changed"'
            self.writes += 1
            return {}
        raise AssertionError(name)


class CloudCRLFTests(unittest.TestCase):
    def test_full_read_preserves_bytes(self):
        for text in ("LF\n", "CRLF\r\n", "\ufeff# café\r\nsecond\n"):
            with self.subTest(text=text), patch.object(cloud, "call", FakeAdapter(text)):
                result = cloud.read("unused", PATH)
                self.assertEqual(result["text"], text)
                self.assertEqual(result["revision"], hashlib.sha256(text.encode()).hexdigest())

    def test_split_pair_page_and_full_read(self):
        text = "x" * (cloud.PAGE - 1) + "\r\nend\r\n"
        with patch.object(cloud, "call", FakeAdapter(text, paged=True)):
            self.assertEqual(cloud.read("unused", PATH)["text"], text)
            page = cloud.read_page("unused", PATH)
            self.assertTrue(page["text"].endswith("\r"))
            self.assertEqual(page["next_offset"], cloud.PAGE)

    def test_invalid_boundary_and_controls(self):
        for text in ("a\rb", "a\x00b", "a\r", "a\r\r\n",
                     "x" * (cloud.PAGE - 1) + "\rY"):
            for paged in (False, True):
                with self.subTest(text=text[-8:], paged=paged):
                    with patch.object(cloud, "call", FakeAdapter(text, paged=paged)):
                        with self.assertRaises(formats.DocumentError):
                            cloud.read("unused", PATH)
                        with self.assertRaises(formats.DocumentError):
                            cloud.read_page("unused", PATH)

    def test_patch_preserves_bytes_and_stale_denial(self):
        adapter = FakeAdapter("\ufeff# a\r\nold\r\nuntouched\n")
        original = adapter.metadata()
        with patch.object(cloud, "call", adapter):
            args = ("unused", PATH, original["sha256"], original["etag"], "synthetic",
                    "old\r\n", "new\r\n")
            preview = cloud.replace(*args)
            self.assertEqual(adapter.writes, 0)
            result = cloud.replace(*args, apply=True)
            self.assertEqual(adapter.text, "\ufeff# a\r\nnew\r\nuntouched\n")
            self.assertEqual(result["revision"], preview["revision"])
            self.assertTrue(result["verified"])
            with self.assertRaises(formats.DocumentError):
                cloud.replace(*args, apply=True)
            self.assertEqual(adapter.writes, 1)

    def test_invalid_patch_never_writes(self):
        adapter = FakeAdapter("old\r\n")
        with patch.object(cloud, "call", adapter):
            meta = adapter.metadata()
            with self.assertRaises(formats.DocumentError):
                cloud.replace("unused", PATH, meta["sha256"], meta["etag"], "synthetic",
                              "old", "bad\r", apply=True)
            self.assertEqual(adapter.writes, 0)

    def test_byte_limit_and_other_format_validator_unchanged(self):
        with self.assertRaises(formats.DocumentError):
            cloud.validate_cloud_text("\r\n" * (cloud.MAX_CLOUD // 2 + 1))
        with self.assertRaises(formats.DocumentError):
            formats.validate_text("still strict\r\n")


if __name__ == "__main__":
    unittest.main()
