"""Bounded, owner-local regular-file recovery manifests.

Trusted, quiescent trees only: not an atomic snapshot or signature verifier.
"""
from bisect import bisect_left
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from .files import BYTE_LIMIT, LIMIT, open_regular
from .text import MAX, read

SCHEMA = 1

def relative_name(name):
    # A manifest is data, never a source of filesystem access instructions.
    if not isinstance(name, str) or not name or len(name) > 4096:
        raise ValueError("invalid relative manifest path")
    if any(c in name for c in ("\\", ":", "\x00")) or any(
        part in ("", ".", "..") for part in name.split("/")
    ):
        raise ValueError("invalid relative manifest path")
    return name

def reparse(s):
    return bool(getattr(s, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))

def identity(s):
    return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

def snapshot(root):
    base = Path(root)
    initial = base.lstat()
    if not stat.S_ISDIR(initial.st_mode) or reparse(initial):
        raise ValueError("expected a real directory")
    rows = []
    count = total = 0
    def fail(error):
        raise error
    for parent, dirs, names in os.walk(base, followlinks=False, onerror=fail):
        dirs.sort()
        count += len(dirs) + len(names)
        if count > LIMIT:
            raise ValueError("manifest exceeds 10000 entries")
        for name in dirs:
            s = (Path(parent) / name).lstat()
            if not stat.S_ISDIR(s.st_mode) or reparse(s):
                raise ValueError("links and special entries are not supported")
        for name in sorted(names):
            path = Path(parent) / name
            relative = relative_name(path.relative_to(base).as_posix())
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or reparse(before):
                raise ValueError("links and special entries are not supported")
            if before.st_size > BYTE_LIMIT - total:
                raise ValueError("manifest exceeds 256 MiB aggregate hashing budget")
            h = hashlib.sha256()
            size = 0
            with open_regular(path, before) as stream:
                opened = os.fstat(stream.fileno())
                # Windows path and descriptor stat calls can expose different
                # timestamp values. Compare identity and size across APIs;
                # compare timestamps only within the same stat API.
                if not os.path.samestat(opened,before) or opened.st_size != before.st_size:
                    raise ValueError("file changed before hashing")
                while chunk := stream.read(min(65536, BYTE_LIMIT-total-size+1)):
                    size += len(chunk)
                    if total + size > BYTE_LIMIT:
                        raise ValueError("manifest exceeds 256 MiB aggregate hashing budget")
                    h.update(chunk)
                if identity(os.fstat(stream.fileno())) != identity(opened):
                    raise ValueError("file changed during hashing")
            if size != before.st_size or identity(path.lstat()) != identity(before):
                raise ValueError("file changed during hashing")
            total += size
            rows.append({"path":relative,"bytes":size,"sha256":h.hexdigest()})
    if identity(base.lstat()) != identity(initial):
        raise ValueError("root changed during hashing")
    result = {"schema_version":SCHEMA,"kind":"regular-file-sha256-manifest",
              "files":sorted(rows,key=lambda row:row["path"])}
    encoded = json.dumps(result,ensure_ascii=True,indent=2)
    # Reserve CRLF expansion as well as the final line ending.
    if len(encoded) + encoded.count("\n") + 2 > MAX:
        raise ValueError("manifest exceeds 4 MiB output limit")
    return result

def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest JSON key")
        result[key] = value
    return result

def entries(obj):
    if not isinstance(obj,dict) or set(obj) != {"schema_version","kind","files"}:
        raise ValueError("invalid manifest envelope")
    if type(obj["schema_version"]) is not int or obj["schema_version"] != SCHEMA or obj["kind"] != "regular-file-sha256-manifest":
        raise ValueError("unsupported manifest schema")
    rows = obj["files"]
    if not isinstance(rows,list) or len(rows)>LIMIT:
        raise ValueError("invalid manifest files")
    result = {}
    total = 0
    for row in rows:
        if not isinstance(row,dict) or set(row) != {"path","bytes","sha256"}:
            raise ValueError("invalid manifest entry")
        name = relative_name(row["path"])
        size, digest = row["bytes"], row["sha256"]
        if name in result or type(size) is not int or size<0 or not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest):
            raise ValueError("invalid manifest entry")
        total += size
        if total > BYTE_LIMIT:
            raise ValueError("manifest exceeds 256 MiB aggregate hashing budget")
        result[name] = (size,digest)
    # A regular file cannot also be an ancestor directory of another file.
    names = sorted(result)
    for name in names:
        prefix = name + "/"
        index = bisect_left(names, prefix)
        if index < len(names) and names[index].startswith(prefix):
            raise ValueError("manifest file is also a directory ancestor")
    return result

def verify(root, manifest_path):
    # Never open a path derived from the supplied manifest. Re-scan only root.
    expected = entries(json.loads(read(manifest_path), object_pairs_hook=unique_pairs))
    actual = entries(snapshot(root))
    missing = sorted(expected.keys()-actual.keys())
    added = sorted(actual.keys()-expected.keys())
    changed = sorted(name for name in expected.keys() & actual.keys()
                     if expected[name] != actual[name])
    return {"matches":not (missing or added or changed),
            "expected_files":len(expected),"actual_files":len(actual),
            "missing":missing,"added":added,"changed":changed}
