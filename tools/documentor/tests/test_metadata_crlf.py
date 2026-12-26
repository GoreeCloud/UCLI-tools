import tempfile
import unittest
from pathlib import Path
from documentor import history, metadata, metadata_edit, metadata_restore, formats
from documentor.workspace import Workspace, digest
from documentor.formats import DocumentError

def doc(number, stamp, body):
    return (f"# Example\n\n| Document control | Value |\n| --- | --- |\n"
            f"| Internal document revision | rev.{number} |\n"
            f"| External document version | 1.0.0 |\n"
            f"| Last edited | {stamp} |\n\n## Purpose\n\n{body}\n").encode()

CURRENT = doc(3, "2021-01-01T00:00:00Z", "Keep α\nChange me\nKeep β").replace(b"\n",b"\r\n")
OLD = doc(1, "2020-01-01T00:00:00Z", "Historical α\nKeep β").replace(b"\n",b"\r\n")

class MetadataCRLFTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name)/"doc.md"
        self.target.write_bytes(CURRENT)
        self.ws = Workspace(self.tmp.name, history_enabled=True)
        self.addCleanup(self.ws.close)

    def test_multiline_patch_preserves_style_and_history(self):
        edits = [{"old":"Keep α\nChange me","new":"Keep α\nChanged\nNew line"}]
        preview = metadata_edit.controlled_patch(self.ws,"doc.md",digest(CURRENT),edits)
        self.assertEqual(preview["line_endings"],"CRLF")
        self.assertEqual(self.target.read_bytes(),CURRENT)
        self.assertEqual(history.list_for(self.ws,"doc.md"),[])
        result = metadata_edit.controlled_patch(self.ws,"doc.md",digest(CURRENT),edits,True,preview["plan_sha256"])
        raw = self.target.read_bytes()
        self.assertEqual(raw.replace(b"\r\n",b"\n").count(b"\r"),0)
        self.assertEqual(raw.count(b"\n"),raw.count(b"\r\n"))
        self.assertTrue(raw.endswith("Keep α\r\nChanged\r\nNew line\r\nKeep β\r\n".encode()))
        self.assertEqual(result["revision"],digest(raw))
        self.assertEqual(history.load(self.ws,"doc.md",digest(CURRENT)),CURRENT)
        self.assertTrue(metadata.evaluate(raw,CURRENT)["ok"])

    def test_crlf_noop_preserves_all_bytes(self):
        edits = [{"old":"Keep α\nChange me","new":"Keep α\nChange me"}]
        preview = metadata_edit.controlled_patch(self.ws,"doc.md",digest(CURRENT),edits)
        result = metadata_edit.controlled_patch(self.ws,"doc.md",digest(CURRENT),edits,True,preview["plan_sha256"])
        self.assertFalse(result["applied"])
        self.assertEqual(self.target.read_bytes(),CURRENT)
        self.assertEqual(history.list_for(self.ws,"doc.md"),[])

    def test_restoration_preserves_style_and_both_snapshots(self):
        old_sha = history.save(self.ws,"doc.md",OLD)
        preview = metadata_restore.restore(self.ws,"doc.md",digest(CURRENT),old_sha)
        self.assertEqual(preview["line_endings"],"CRLF")
        result = metadata_restore.restore(self.ws,"doc.md",digest(CURRENT),old_sha,True,preview["plan_sha256"])
        raw = self.target.read_bytes()
        self.assertEqual(raw.count(b"\n"),raw.count(b"\r\n"))
        self.assertTrue(raw.endswith("Historical α\r\nKeep β\r\n".encode()))
        self.assertEqual(result["revision"],digest(raw))
        self.assertEqual(history.load(self.ws,"doc.md",old_sha),OLD)
        self.assertEqual(history.load(self.ws,"doc.md",digest(CURRENT)),CURRENT)
        self.assertTrue(metadata.evaluate(raw,CURRENT)["ok"])

    def test_mixed_lone_cr_bom_and_control_characters_refused(self):
        edits = [{"old":"Change me","new":"Changed"}]
        for raw in (CURRENT.replace(b"\r\n",b"\n",1),CURRENT.replace(b"\r\n",b"\r",1),
                    b"\xef\xbb\xbf"+CURRENT,CURRENT+b"\x00"):
            self.target.write_bytes(raw)
            with self.assertRaises(DocumentError):
                metadata_edit.controlled_patch(self.ws,"doc.md",digest(raw),edits)
            self.assertEqual(self.target.read_bytes(),raw)

    def test_cross_style_and_explicit_crlf_patch_refused(self):
        old_sha = history.save(self.ws,"doc.md",OLD.replace(b"\r\n",b"\n"))
        with self.assertRaises(DocumentError):
            metadata_restore.restore(self.ws,"doc.md",digest(CURRENT),old_sha)
        with self.assertRaises(DocumentError):
            metadata_edit.controlled_patch(self.ws,"doc.md",digest(CURRENT),
                                          [{"old":"Keep α\r\nChange me","new":"Changed"}])
        self.assertEqual(self.target.read_bytes(),CURRENT)

    def test_raw_size_bound(self):
        with self.assertRaises(DocumentError):
            metadata_edit.encode_document("\n"*(formats.MAX_PLAIN//2+1),"\r\n")
        with self.assertRaises(DocumentError):
            metadata_edit.decode_document(b"\r\n"*(formats.MAX_PLAIN//2+1))
