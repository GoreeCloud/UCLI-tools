"""Read-only count check for a <Platform>/<Product>/ artifact tree.

Lists directory entries only. Never opens, hashes, moves or deletes a file.
An unreadable or implausible tree raises instead of reporting compliance.
"""
import os
from pathlib import Path

from .artifact_retention import CAP, PLATFORMS

MAX_ENTRIES = 4096
MAX_DEPTH = 16
FINDING_EXIT = 3


def _entries(directory, budget):
    with os.scandir(directory) as found:
        rows = []
        for entry in found:
            budget[0] -= 1
            if budget[0] < 0:
                raise ValueError("artifact tree exceeds entry limit")
            if entry.is_symlink():
                kind = "other"
            elif entry.is_dir(follow_symlinks=False):
                kind = "directory"
            elif entry.is_file(follow_symlinks=False):
                kind = "file"
            else:
                kind = "other"
            rows.append((entry.name, kind, entry.path))
    return sorted(rows)


def _product(directory, budget):
    count = {"file": 0, "directory": 0, "other": 0}
    pending = [(directory, 1)]
    while pending:
        current, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise ValueError("artifact tree exceeds depth limit")
        for _, kind, path in _entries(current, budget):
            count[kind] += 1
            if kind == "directory":
                pending.append((path, depth + 1))
    return count


def audit(root):
    """Count every file below each product folder against the shared limit."""
    path = Path(root)
    if not path.is_absolute() or path.is_symlink():
        raise ValueError("expected an absolute artifact folder that is not a link")
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise ValueError("expected an artifact folder")
    budget = [MAX_ENTRIES]
    products, findings = [], []

    def finding(code, platform=None, product=None, count=1):
        findings.append({"code": code, "platform": platform, "product": product, "count": count})

    top = _entries(path, budget)
    if not any(kind == "directory" and name in PLATFORMS for name, kind, _ in top):
        raise ValueError("no known platform folder; wrong or unavailable artifact folder")
    loose = sum(kind != "directory" for _, kind, _ in top)
    if loose:
        finding("loose-entry", count=loose)
    for platform, kind, platform_path in top:
        if kind != "directory":
            continue
        if platform not in PLATFORMS:
            finding("unknown-platform", platform)
        children = _entries(platform_path, budget)
        loose = sum(kind != "directory" for _, kind, _ in children)
        if loose:
            finding("loose-entry", platform, count=loose)
        for product, kind, product_path in children:
            if kind != "directory":
                continue
            count = _product(product_path, budget)
            files = count["file"]
            products.append({"platform": platform, "product": product, "files": files,
                             "over_by": max(0, files - CAP)})
            if files > CAP:
                finding("over-limit", platform, product, files - CAP)
            if count["directory"]:
                finding("nested-folder", platform, product, count["directory"])
            if count["other"]:
                finding("unsupported-entry", platform, product, count["other"])
    if not products:
        raise ValueError("no product folder found; compliance not established")
    return {"schema_version": 1, "kind": "artifact-limit-audit", "ok": not findings,
            "limit": CAP, "products": products, "findings": findings,
            "contents_verified": False, "changes_made": False}
