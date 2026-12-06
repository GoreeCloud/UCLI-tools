"""Read-only bounded audit of an explicitly selected private Markdown snapshot.

This is not a general Markdown parser or remote execution interface. Use only
an owner-controlled, quiescent root and a trusted revision-pinned manifest.
"""
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .files import open_regular

MAX_FILES = 512
MAX_BYTES = 2 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024
MAX_LINKS = 8192
LINK = re.compile(r"\]\(([^()\r\n]{1,1024})\)")
SHA = re.compile(r"[0-9a-f]{64}")


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate manifest key")
        result[key] = value
    return result


def kind(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("links and reparse points are not permitted")
    return info


def bounded(path, limit):
    info = kind(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError("invalid or oversized regular file")
    with open_regular(path, info) as stream:
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if len(data) > limit or len(data) != info.st_size or after.st_mtime_ns != info.st_mtime_ns:
        raise ValueError("file changed or exceeded limit")
    return data


def components(value):
    if not isinstance(value, str) or not value or len(value) > 512:
        raise ValueError("invalid manifest path")
    parts = value.split("/")
    if any(not p or p in (".", "..") or p.endswith((" ", ".")) or
           any(ord(c) < 32 or c in '\\:<>"|?*' for c in p) for p in parts):
        raise ValueError("invalid manifest path")
    return parts


def target(root, parts):
    path = root
    for i, part in enumerate(parts):
        path = path / part
        info = kind(path)
        if i < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError("invalid intermediate directory")
    return path, info if parts else kind(root)


def link_parts(value, parent):
    url = urlsplit(value)
    if url.scheme or url.netloc or value.startswith("#"):
        return None
    if url.query or not url.path or url.path.startswith(("/", "\\")):
        raise ValueError("unsupported local link")
    raw = unquote(url.path, errors="strict")
    if "\\" in raw or ":" in raw or any(ord(c) < 32 for c in raw):
        raise ValueError("invalid local link")
    parts = list(parent)
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                raise ValueError("link escapes root")
            parts.pop()
        else:
            parts.extend(components(part))
    return parts


def audit(root, manifest):
    counts = dict(files_expected=0, files_verified=0, missing=0, changed=0,
                  invalid=0, unexpected=0, links_checked=0, links_missing=0,
                  links_invalid=0, links_skipped=0)
    try:
        root = Path(root)
        if not stat.S_ISDIR(kind(root).st_mode):
            raise ValueError("invalid root")
        model = json.loads(bounded(Path(manifest), MAX_BYTES), object_pairs_hook=pairs)
        if not isinstance(model, dict) or set(model) != {"schema_version", "files"} or type(model["schema_version"]) is not int or model["schema_version"] != 1:
            raise ValueError("invalid manifest schema")
        entries = model["files"]
        if not isinstance(entries, dict) or not 1 <= len(entries) <= MAX_FILES:
            raise ValueError("invalid manifest size")
        grouped = {}
        folded = set()
        for name, digest in entries.items():
            parts = components(name)
            if len(parts) < 2 or not name.endswith(".md") or not isinstance(digest, str) or not SHA.fullmatch(digest) or name.casefold() in folded:
                raise ValueError("invalid manifest entry")
            folded.add(name.casefold())
            grouped.setdefault(tuple(parts[:-1]), set()).add(parts[-1])
        counts["files_expected"] = len(entries)
        total = 0
        for parent, names in sorted(grouped.items()):
            try:
                folder, info = target(root, parent)
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError("invalid directory")
                with os.scandir(folder) as iterator:
                    for number, entry in enumerate(iterator, 1):
                        if number > MAX_FILES:
                            raise ValueError("directory inventory limit")
                        if entry.name not in names:
                            counts["unexpected"] += 1
            except FileNotFoundError:
                pass
            except (OSError, ValueError):
                counts["invalid"] += 1
            for name in sorted(names):
                rel = "/".join((*parent, name))
                try:
                    path, _ = target(root, (*parent, name))
                    data = bounded(path, MAX_BYTES)
                    total += len(data)
                    if total > MAX_TOTAL:
                        raise RuntimeError("total byte budget exceeded")
                    text = data.decode("utf-8")
                    if hashlib.sha256(data).hexdigest() == entries[rel]:
                        counts["files_verified"] += 1
                    else:
                        counts["changed"] += 1
                    for match in LINK.finditer(text):
                        if counts["links_checked"] + counts["links_skipped"] + counts["links_invalid"] >= MAX_LINKS:
                            raise RuntimeError("link budget exceeded")
                        try:
                            parts = link_parts(match.group(1), parent)
                            if parts is None:
                                counts["links_skipped"] += 1
                                continue
                            counts["links_checked"] += 1
                            _, linked = target(root, parts)
                            if not (stat.S_ISDIR(linked.st_mode) or stat.S_ISREG(linked.st_mode)):
                                counts["links_invalid"] += 1
                        except FileNotFoundError:
                            counts["links_missing"] += 1
                        except (OSError, ValueError):
                            counts["links_invalid"] += 1
                except FileNotFoundError:
                    counts["missing"] += 1
                except (OSError, ValueError):
                    counts["invalid"] += 1
        ok = counts["files_verified"] == counts["files_expected"] and not any(
            counts[k] for k in ("missing", "changed", "invalid", "unexpected", "links_missing", "links_invalid"))
        return {"schema_version": 1, "ok": ok, "status": "complete", **counts}
    except (OSError, ValueError, RuntimeError, RecursionError):
        # No private paths, filenames, document content, hashes or exception text.
        return {"schema_version": 1, "ok": False, "status": "refused", **counts}
