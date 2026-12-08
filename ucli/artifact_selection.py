"""Artifact-addressed owner-local selection schema 2; separate workspace."""
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import stat
import sys
from pathlib import Path

from . import fleet, manifest

LIMIT = 4096
STATE = "selection.json"
LAYOUT = b"ucli-artifact-layout-v1\n"

def _hex(value, n):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % n, value) is not None

def _private(s, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return (kind(s.st_mode) and s.st_uid == os.getuid()
            and not s.st_mode & 0o077 and (directory or s.st_nlink == 1))

@contextlib.contextmanager
def _locked(workspace):
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("selection platform not qualified")
    import fcntl
    root = Path(workspace)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("expected canonical private workspace")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if not _private(os.fstat(fd), True):
            raise ValueError("workspace must be owner-private")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("selection workspace busy") from None
        marker = os.open("artifact-layout", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(marker,"rb") as f:
            if not _private(os.fstat(f.fileno())) or f.read(len(LAYOUT)+1)!=LAYOUT:
                raise ValueError("artifact workspace marker required")
        yield root, fd
    finally:
        os.close(fd)

def _ref(ref):
    return (isinstance(ref, dict) and set(ref) == {"slot", "approval_sha256", "source_commit"}
            and _hex(ref["slot"], 64) and ref["slot"] == ref["approval_sha256"]
            and _hex(ref["source_commit"],40))

def _read(fd):
    try:
        f = os.open(STATE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None, "absent"
    with os.fdopen(f, "rb") as stream:
        s = os.fstat(stream.fileno())
        if not _private(s) or s.st_size > LIMIT:
            raise ValueError("invalid selection file")
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("selection file exceeds limit")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=manifest.unique_pairs)
    if (not isinstance(obj, dict) or set(obj) != {"schema_version", "active", "previous"}
        or type(obj["schema_version"]) is not int or obj["schema_version"] != 2
        or not _ref(obj["active"]) or (obj["previous"] is not None and
        (not _ref(obj["previous"]) or obj["previous"]["slot"] == obj["active"]["slot"]))):
        raise ValueError("invalid selection state")
    return obj, hashlib.sha256(raw).hexdigest()

def _encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")

def _write(fd, raw):
    temp = ".selection-" + secrets.token_hex(16)
    f = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    replaced = False
    try:
        with os.fdopen(f, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, STATE, src_dir_fd=fd, dst_dir_fd=fd)
        replaced = True
        os.fsync(fd)
    except OSError:
        if replaced:
            raise ValueError("selection write outcome uncertain; inspect state before retry") from None
        raise
    finally:
        if not replaced:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass

def _verify_slot(root, ref, approval):
    if not _ref(ref):
        raise ValueError("invalid artifact reference")
    releases = root / "releases"
    slot = releases / ref["slot"]
    for p in (releases, slot):
        if not _private(p.lstat(), True):
            raise ValueError("release directories must be owner-private")
    if slot.resolve(strict=True) != slot:
        raise ValueError("invalid release path")
    # Bind slot name to exact committed payload. No candidate code is executed.
    if not fleet.verify(slot, approval, ref["approval_sha256"])["ok"]:
        raise ValueError("release payload drift")
    if (slot / "SOURCE-COMMIT").read_bytes() != (ref["source_commit"] + "\n").encode("ascii"):
        raise ValueError("artifact source commit mismatch")

def _result(obj, digest, applied=False):
    return {"schema_version": 2, "kind": "ucli-artifact-selection",
            "state_sha256": digest, "selection": obj, "applied": applied,
            "launcher_changed": False, "activation_authorized": False,
            "remote_execution_allowed": False}

def status(workspace):
    with _locked(workspace) as (_, fd):
        obj, digest = _read(fd)
        return _result(obj, digest)

def _change(workspace, slot, approval, approval_sha256, expected_state, apply, rollback, before_commit, source_commit):
    if not _hex(slot,64) or slot != approval_sha256 or not _hex(source_commit,40) or not callable(before_commit):
        raise ValueError("invalid release reference")
    if expected_state != "absent" and not _hex(expected_state, 64):
        raise ValueError("invalid expected selection digest")
    ref = {"slot": slot, "approval_sha256": approval_sha256,"source_commit":source_commit}
    with _locked(workspace) as (root, fd):
        old, digest = _read(fd)
        if digest != expected_state:
            raise ValueError("stale selection; inspect state")
        if rollback and (old is None or old["previous"] != ref):
            raise ValueError("rollback must match retained previous reference")
        if old is not None and old["active"]["slot"] == slot:
            raise ValueError("release already selected")
        _verify_slot(root, ref, approval)
        new = {"schema_version": 2, "active": ref,
               "previous": old["active"] if old else None}
        raw = _encode(new)
        new_digest = hashlib.sha256(raw).hexdigest()
        health = before_commit(root, ref)
        _verify_slot(root, ref, approval)
        if apply:
            _write(fd, raw)
            try:
                actual, actual_digest = _read(fd)
            except (OSError, ValueError, RecursionError):
                raise ValueError("selection readback uncertain; inspect state") from None
            if actual != new or actual_digest != new_digest:
                raise ValueError("selection readback uncertain; inspect state")
        result = _result(new, new_digest, apply)
        if before_commit is not None:
            result["health"] = health
        return result
