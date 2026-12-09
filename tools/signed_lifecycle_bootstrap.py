#!/usr/bin/env python3
"""Independently trusted bootstrap for an owner-private exact controller tree.

Invoke via a separately reviewed absolute interpreter and script path with
-I -B. Pin this script and expected manifest digest outside the controller.
"""
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

MAX_MANIFEST = 65536
MAX_FILES = 256
MAX_BYTES = 8 * 1024 * 1024

def _private(s, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return (kind(s.st_mode) and s.st_uid == os.getuid()
            and not s.st_mode & 0o077 and (directory or s.st_nlink == 1))

def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not _private(s) or s.st_size > limit:
            raise ValueError("invalid private controller file")
        data = f.read(limit + 1)
        end = os.fstat(f.fileno())
        if len(data) > limit or (s.st_size, s.st_mtime_ns, s.st_ctime_ns) != (end.st_size, end.st_mtime_ns, end.st_ctime_ns):
            raise ValueError("controller file changed")
    return data

def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate manifest key")
        result[key] = value
    return result

def verify(root, manifest, expected_digest):
    if sys.platform != "linux" or not re.fullmatch("[0-9a-f]{64}", expected_digest):
        raise ValueError("unsupported bootstrap platform or digest")
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root or not _private(root.lstat(), True):
        raise ValueError("canonical owner-private controller root required")
    raw = _read(manifest, MAX_MANIFEST)
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("controller manifest digest mismatch")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
    if not isinstance(obj,dict) or set(obj)!={"schema_version","source_commit","files"} or type(obj["schema_version"]) is not int or obj["schema_version"] != 1 or not isinstance(obj["source_commit"],str) or not re.fullmatch("[0-9a-f]{40}",obj["source_commit"]):
        raise ValueError("invalid controller manifest")
    files=obj["files"]
    if not isinstance(files,dict) or not 1<=len(files)<=MAX_FILES:
        raise ValueError("invalid controller file count")
    required={"ucli/__init__.py","ucli/signed_managed_launcher.py","ucli/selection.py","ucli/fleet.py","ucli/activation.py","ucli/runtime_guard.py","ucli/native_guard.py","ucli/fleet_signature.py","ucli/signed_lifecycle.py","ucli/ssh_guard.py","ucli/artifact_selection.py"}
    if not required <= files.keys():
        raise ValueError("missing required controller files")
    if not all(re.fullmatch(r"ucli/[A-Za-z0-9_]+\.py",k) and isinstance(v,str) and re.fullmatch("[0-9a-f]{64}",v) for k,v in files.items()):
        raise ValueError("unsupported controller file entry")
    if {p.name for p in root.iterdir()} != {"ucli"}:
        raise ValueError("unexpected controller root entries")
    package=root/"ucli"
    if not _private(package.lstat(),True):
        raise ValueError("invalid controller package directory")
    actual={f"ucli/{p.name}" for p in package.iterdir()}
    if actual!=files.keys():
        raise ValueError("controller file set drift")
    total=0
    for name,digest in sorted(files.items()):
        data=_read(root/name,MAX_BYTES-total)
        total+=len(data)
        if hashlib.sha256(data).hexdigest()!=digest:
            raise ValueError("controller file digest mismatch")
    return root

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if len(args)<8:
        return 2
    controller,manifest,pin,workspace,policy,policy_pin,operation,slot,*tail=args
    if operation=="admit":
        if tail:return 2
    elif operation in ("activate","recover"):
        if len(tail) not in (1,2) or (len(tail)==2 and tail[1]!="--apply"):
            return 2
    else:return 2
    if not re.fullmatch("[0-9a-f]{64}",slot):
        return 2
    try:
        if not sys.flags.isolated or not sys.dont_write_bytecode:
            raise ValueError("isolated no-bytecode interpreter required")
        if any(k.startswith("LD_") or k in {"GLIBC_TUNABLES","GCONV_PATH","LOCPATH","PYTHONHOME","PYTHONPATH"} for k in os.environ):
            raise ValueError("loader or import override environment refused")
        root=verify(controller,manifest,pin)
        sys.path.insert(0,str(root))
        from ucli import signed_lifecycle
        if operation=="admit":
            result=signed_lifecycle.admit(workspace,policy,policy_pin,slot)
        else:
            result=signed_lifecycle.change(workspace,policy,policy_pin,slot,tail[0],apply=len(tail)==2,rollback=operation=="recover")
        print(json.dumps(result,sort_keys=True))
        return 0
    except (OSError,ValueError,RecursionError):
        print("signed lifecycle bootstrap refused; inspect private state",file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())
