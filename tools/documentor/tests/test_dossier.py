import contextlib
import io
import json
import unittest
from unittest.mock import patch

from documentor import cli, dossier
from documentor.formats import DocumentError


DIRECTORY = "Projects/Example"


def listing(names, folders=()):
    entries = [{"name": n, "type": "file"} for n in names]
    entries.extend({"name": n, "type": "folder"} for n in folders)
    return {"directory": DIRECTORY, "entries": entries, "count": len(entries),
            "depth": 1, "grants_access": False}


class DossierTests(unittest.TestCase):
    def test_all_nine_roles_and_existing_equivalents(self):
        names = [n.replace("-", " ").lower() for n in dossier.ROLES]
        report = dossier.classify(DIRECTORY, listing(names))
        self.assertTrue(report["structure_complete"])
        self.assertFalse(report["content_verified"])
        self.assertFalse(report["compliance_verified"])
        self.assertEqual(len(report["roles"]), 9)
        self.assertTrue(all(r["status"] == "present" for r in report["roles"]))

    def test_missing_ambiguous_and_folder_do_not_count(self):
        report = dossier.classify(DIRECTORY, listing(
            ["IMPLEMENTED-FEATURES.md", "IMPLEMENTED FEATURES.md", "unknown.md",
             "LICENSE.txt", "DEſCRIPTION.md"], ["ROADMAP.md"]))
        roles = {r["role"]: r for r in report["roles"]}
        self.assertEqual(roles["IMPLEMENTED-FEATURES.md"]["status"], "ambiguous")
        self.assertEqual(roles["ROADMAP.md"]["status"], "missing")
        self.assertEqual(roles["LICENSE.md"]["status"], "missing")
        self.assertEqual(roles["DESCRIPTION.md"]["status"], "missing")
        self.assertFalse(report["structure_complete"])
        self.assertNotIn("unknown.md", json.dumps(report))

    def test_singular_changelog_is_equivalent_but_duplicates_remain_ambiguous(self):
        for names, status in ((["CHANGELOG.md"], "present"),
                              (["changelog.md", "CHANGELOGS.md"], "ambiguous"),
                              (["CHANGELOG.txt", "RELEASE-NOTES.md"], "missing")):
            report = dossier.classify(DIRECTORY, listing(names))
            row = next(r for r in report["roles"] if r["role"] == "CHANGELOGS.md")
            self.assertEqual(row["status"], status)
            self.assertFalse(report["compliance_verified"])

    def test_scope_refusal_before_provider_call(self):
        with patch("documentor.dossier.cloud.list_directory") as provider:
            for value in (".", "Projects", "Private/Example", "Projects/../Other",
                          "Projects/Example/Child", "Projects//Example", "Projects/.hidden",
                          "/Projects/Example", "Projects/Example\\Other"):
                with self.subTest(value=value), self.assertRaises(DocumentError):
                    dossier.audit("/helper", value)
            provider.assert_not_called()

    def test_malformed_listings_refused(self):
        for change in ({"directory": "Projects/Other"}, {"depth": 2}, {"depth": True},
                       {"grants_access": True}, {"count": False}, {"count": 3},
                       {"entries": [{"name": "../bad", "type": "file"}]}):
            data = listing(["DESCRIPTION.md"])
            data.update(change)
            with self.subTest(change=change), self.assertRaises(DocumentError):
                dossier.classify(DIRECTORY, data)
        with self.assertRaises(DocumentError):
            dossier.classify(DIRECTORY, listing(["DESCRIPTION.md"] * 2))
        with self.assertRaises(DocumentError):
            dossier.classify(DIRECTORY, listing([f"{i}.md" for i in range(257)]))

    def test_cli_exact_read_only_provider(self):
        with patch("documentor.dossier.cloud.list_directory", return_value=listing([])) as provider:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = cli.main(["cloud-dossier", DIRECTORY, "--helper", "/helper"])
            self.assertEqual(code, 0)
            provider.assert_called_once_with("/helper", DIRECTORY)
            self.assertFalse(json.loads(output.getvalue())["structure_complete"])

    def test_mcp_requires_exact_directory_grant(self):
        name = "cloud_project_dossier"
        with patch("documentor.dossier.cloud.list_directory", return_value=listing([])) as provider:
            with self.assertRaises(DocumentError):
                cli.cloud_dispatch("/helper", set(), set(), name, {"directory": DIRECTORY})
            with self.assertRaises(DocumentError):
                cli.cloud_dispatch("/helper", set(), set(), name, {"directory": DIRECTORY}, {"Projects"})
            provider.assert_not_called()
            result = cli.cloud_dispatch("/helper", set(), set(), name, {"directory": DIRECTORY}, {DIRECTORY})
            provider.assert_called_once_with("/helper", DIRECTORY)
            self.assertFalse(result["compliance_verified"])
        tool = next(t for t in cli.cloud_tools(False, True) if t["name"] == name)
        self.assertTrue(tool["annotations"]["readOnlyHint"])
        self.assertFalse(tool["annotations"]["destructiveHint"])
        self.assertNotIn(name, [t["name"] for t in cli.cloud_tools(False)])
