"""Read-only project dossier filename audit; no content or compliance claims."""
from . import cloud
from .formats import DocumentError

ROLES = (
    "DESCRIPTION.md",
    "ROADMAP.md",
    "IMPLEMENTED-FEATURES.md",
    "PLANNED-FEATURES.md",
    "DESIGN-PLANS.md",
    "LICENSE.md",
    "INTEGRATIONS.md",
    "CHANGELOGS.md",
    "COMPETITIVE-OBJECTIVES.md",
)


def check_project(directory):
    cloud.directory_check(directory)
    if directory.count("/") != 1 or not directory.startswith("Projects/"):
        raise DocumentError("dossier requires one exact direct Projects child")


def classify(directory, listing):
    """Classify only the nine known filename roles from a direct listing."""
    check_project(directory)
    if (type(listing) is not dict or listing.get("directory") != directory
            or type(listing.get("depth")) is not int or listing["depth"] != 1
            or listing.get("grants_access") is not False):
        raise DocumentError("invalid dossier listing")
    entries = listing.get("entries")
    if (type(entries) is not list or len(entries) > 256
            or type(listing.get("count")) is not int
            or listing["count"] != len(entries)):
        raise DocumentError("invalid dossier listing")
    seen = set()
    files = []
    for row in entries:
        if (type(row) is not dict or set(row) != {"name", "type"}
                or type(row["name"]) is not str or "/" in row["name"]
                or row["type"] not in ("file", "folder") or row["name"] in seen):
            raise DocumentError("invalid dossier entry")
        name = row["name"]
        cloud.directory_check(name)
        if name == ".":
            raise DocumentError("invalid dossier entry")
        seen.add(name)
        if row["type"] == "file" and name.isascii():
            files.append(name)
    roles = []
    for role in ROLES:
        accepted = {role.upper(), role.replace("-", " ").upper()}
        if role == "CHANGELOGS.md":
            accepted.add("CHANGELOG.MD")
        matches = sorted(name for name in files if name.upper() in accepted)
        status = "present" if len(matches) == 1 else "ambiguous" if matches else "missing"
        roles.append({"role": role, "status": status, "matches": matches})
    return {
        "schema_version": 1,
        "kind": "project_dossier_filename_audit",
        "directory": directory,
        "roles": roles,
        "structure_complete": all(row["status"] == "present" for row in roles),
        "content_verified": False,
        "compliance_verified": False,
        "scope": "direct_filenames_only",
    }


def audit(helper, directory):
    check_project(directory)
    return classify(directory, cloud.list_directory(helper, directory))
