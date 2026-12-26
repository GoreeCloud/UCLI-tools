"""Control-table headings, body openings and size accepted by controlled edits."""
import hashlib
import tempfile
import unittest
from pathlib import Path
from documentor import formats, metadata, metadata_edit, metadata_restore
from documentor.formats import DocumentError
from documentor.workspace import Workspace

HEAD = ("# Example\n\n| {0} | Value |\n| --- | --- |\n| Internal document revision | rev.4 |\n"
        "| External document version | 1.0.0 |\n| Last edited | 2025-01-01T00:00:00+00:00 |\n\n")
SECOND = "\n\n| Document control | Value |\n| --- | --- |\n| Internal document revision | rev.90 |\n| Last edited | 2025-01-01T00:00:00Z |\n"


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "a.md"
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)

    def sha(self):
        return hashlib.sha256(self.path.read_bytes()).hexdigest()

    def save(self, text, edits):
        self.path.write_bytes(text.encode())
        plan = metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), edits)
        return metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), edits, True, plan["plan_sha256"])

    def test_field_heading_and_plain_opening(self):
        for head in ("Document control", "Field"):
            for body in ("## Tasks\nold text\n", "Opening words.\n\n- old text\n", "- old text\n", "| A | B |\n| --- | --- |\n| old text | 2 |\n"):
                with self.subTest(head=head, body=body):
                    source = HEAD.format(head) + body
                    result = self.save(source, [{"old": "old text", "new": "new text"}])
                    self.assertTrue(result["applied"])
                    self.assertEqual(result["internal_revision"], "rev.5")
                    saved = self.path.read_text()
                    self.assertEqual(saved, source.replace("old text", "new text").replace("rev.4", "rev.5")
                                     .replace("2025-01-01T00:00:00+00:00", result["last_edited"]))
                    self.assertEqual(metadata.evaluate(saved.encode(), source.encode())["transition"], "advanced")

    def test_other_headings_and_layouts_stay_refused(self):
        good = HEAD.format("Field") + "Text\n"
        for text in (HEAD.format("Setting") + "Text\n", good.replace("# Example\n\n", "# Example\n\nIntro\n\n"),
                     HEAD.format("Field"), HEAD.format("Field") + "\nText\n", good.replace("| External", "| Internal document revision | rev.4 |\n| External")):
            self.path.write_bytes(text.encode())
            with self.subTest(text=text[:60]), self.assertRaises(DocumentError):
                metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "Text", "new": "New"}])
            self.assertEqual(self.path.read_bytes(), text.encode())

    def test_second_control_table_is_refused_in_the_preview(self):
        source = HEAD.format("Field") + "Text\n"
        self.path.write_bytes(source.encode())
        with self.assertRaises(DocumentError):
            metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "Text", "new": "Text" + SECOND}])
        self.assertEqual(self.path.read_bytes(), source.encode())

    def test_emptied_or_blank_opening_is_refused(self):
        self.path.write_bytes((HEAD.format("Field") + "Text").encode())
        for new in ("", "\nText", " Text"):
            with self.subTest(new=new), self.assertRaises(DocumentError):
                metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "Text", "new": new}])

    def test_large_existing_document_and_its_limit(self):
        filler = "x" * 99 + "\n"
        source = HEAD.format("Document control") + "## Log\nold text\n" + filler * 9000
        self.assertGreater(len(source), formats.MAX_TEXT)
        self.assertTrue(self.save(source, [{"old": "old text", "new": "new text"}])["readback_verified"])
        limit = source + "y" * (formats.MAX_PLAIN - len(source))
        self.path.write_bytes(limit.encode())
        self.assertFalse(metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "old text", "new": "new text"}])["applied"])
        with self.assertRaises(DocumentError):
            metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "old text", "new": "longer new text"}])
        self.path.write_bytes(limit.encode() + b"z")
        with self.assertRaises(DocumentError):
            metadata_edit.controlled_patch(self.ws, "a.md", self.sha(), [{"old": "old text", "new": "new text"}])

    def test_restore_of_a_document_that_opens_with_text(self):
        source = HEAD.format("Field") + "Opening words.\n"
        first = hashlib.sha256(source.encode()).hexdigest()
        self.save(source, [{"old": "Opening", "new": "Changed"}])
        plan = metadata_restore.restore(self.ws, "a.md", self.sha(), first)
        self.assertEqual(plan["internal_revision"], "rev.6")
        self.assertTrue(plan["changed"])


if __name__ == "__main__":
    unittest.main()
