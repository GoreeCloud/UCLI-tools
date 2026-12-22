"""SafeExec advisory copy planning. Never executes or authorizes a mutation."""
import hashlib
import hmac
import json
import os
import re
import stat
from pathlib import Path
from . import files


def _identity(st):
    return [st.st_dev, st.st_ino, st.st_mode]


def _snapshot(st):
    return _identity(st) + [st.st_size, st.st_mtime_ns, st.st_ctime_ns]


def _no_links(path):
    for part in (*reversed(path.parents), path):
        st = part.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
            raise ValueError("link or reparse point in reviewed path")
    return st


def _absolute(value):
    p = Path(value).absolute()
    if ".." in p.parts:
        raise ValueError("parent traversal not allowed in plan")
    return p


def _absent(path):
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise ValueError("destination already exists")


def copy_plan(source, destination):
    src, dst = _absolute(source), _absolute(destination)
    try:
        before = _no_links(src)
        parent = _no_links(dst.parent)
        if not stat.S_ISREG(before.st_mode) or not stat.S_ISDIR(parent.st_mode):
            raise ValueError("regular source and existing directory required")
        _absent(dst)
        evidence = files.digest(src)
        if evidence["bytes"] != before.st_size or _snapshot(_no_links(src)) != _snapshot(before):
            raise ValueError("source changed during planning")
        if _identity(_no_links(dst.parent)) != _identity(parent):
            raise ValueError("destination parent changed during planning")
        _absent(dst)
    except OSError:
        raise ValueError("path unavailable for reviewed copy plan") from None
    return _bound_plan(src, dst, before, parent, evidence)

def _bound_plan(src, dst, before, parent, evidence):
    # Shared exact schema for preview and historical plan reconstruction.
    # Only copy_plan independently observes destination absence.
    plan = {
        "schema_version": 1,
        "kind": "safeexec-copy-plan",
        "operation": "exclusive-new-copy",
        "source": str(src), "destination": str(dst),
        "source_snapshot": _snapshot(before),
        "source_sha256": evidence["sha256"],
        "source_bytes": evidence["bytes"],
        "destination_parent_identity": _identity(parent),
        "destination_absent_observed": True,
        "overwrite_allowed": False,
        "execution_authorized": False,
        "atomic_snapshot": False,
        "apply_supported": False,
    }
    payload = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return {"plan": plan, "plan_sha256": hashlib.sha256(payload).hexdigest(),
            "status": "advisory-preview", "ok": True}


def recheck_copy(source, destination, expected_plan_sha256):
    if not isinstance(expected_plan_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_plan_sha256):
        raise ValueError("expected exactly 64 hexadecimal plan digest characters")
    result = {"schema_version": 1, "kind": "safeexec-copy-recheck",
              "ok": False, "execution_authorized": False, "apply_supported": False}
    try:
        current = copy_plan(source, destination)
    except (OSError, ValueError):
        return dict(result, status="unavailable-or-changed")
    match = hmac.compare_digest(current["plan_sha256"], expected_plan_sha256.lower())
    return dict(result, ok=match, status="matches-reviewed-plan" if match else "plan-changed")
