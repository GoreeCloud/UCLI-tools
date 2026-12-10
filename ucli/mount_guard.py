"""Read-only Linux mount admission snapshot; never mounts or writes."""
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess

def _query(command):
    try:
        p = subprocess.run(command, capture_output=True, timeout=3, check=True,
                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        if len(p.stdout) > 16384:
            raise ValueError("mount inspection output exceeds bound")
        return p.stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise ValueError("mount inspection unavailable") from None

def _directory(value):
    if not isinstance(value, str) or len(value) > 4096 or any(ord(c) < 32 for c in value):
        raise ValueError("invalid directory argument")
    p = Path(value)
    if not p.is_absolute() or p == Path("/") or str(p) != value or p.resolve(strict=True) != p or not p.is_dir():
        raise ValueError("absolute canonical non-root directory required")
    return p

def _record(mount):
    try:
        rows = json.loads(_query(["/usr/bin/findmnt", "-J", "-M", str(mount),
                                  "-o", "SOURCE,TARGET,OPTIONS,FSROOT"]))["filesystems"]
        if len(rows) != 1:
            raise ValueError
        row = rows[0]
        if row["target"] != str(mount) or row["fsroot"] != "/" or not isinstance(row["options"], str):
            raise ValueError
        return row
    except (ValueError, KeyError, TypeError, IndexError):
        raise ValueError("exact whole-filesystem mount not established") from None

def _block_uuid(source):
    if not isinstance(source, str) or not source.startswith("/dev/") or "[" in source:
        raise ValueError("block-backed mount required")
    if not stat.S_ISBLK(Path(source).stat().st_mode):
        raise ValueError("block-backed mount required")
    result = _query(["/usr/bin/lsblk", "-dn", "-o", "UUID", "--", source]).strip()
    if not re.fullmatch(r"[A-Za-z0-9-]{1,128}", result):
        raise ValueError("filesystem identity unavailable")
    return result

def _verdict(expected, actual, options, mount_stat, export_stat, root_stat, uid):
    opts = set(options.split(","))
    checks = {
        "expected_uuid": expected == actual,
        "writable": "rw" in opts and "ro" not in opts,
        "safe_mount_flags": {"nodev", "nosuid", "noexec"} <= opts,
        "separate_filesystem": mount_stat.st_dev == export_stat.st_dev != root_stat.st_dev,
        "owner_only": all(s.st_uid == uid and stat.S_IMODE(s.st_mode) & 0o077 == 0
                          for s in (mount_stat, export_stat)),
    }
    return {"schema": "ucli.mount-check.v1", "ok": all(checks.values()),
            "checks": checks, "snapshot_only": True, "writes_performed": False}

def check(mount_path, expected_uuid, export_path):
    if platform.system() != "Linux":
        raise ValueError("mount inspection supports Linux only")
    if not isinstance(expected_uuid, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", expected_uuid):
        raise ValueError("invalid expected filesystem UUID")
    try:
        mount = _directory(mount_path)
        export = _directory(export_path)
        if mount not in export.parents:
            raise ValueError("export must be a strict descendant of mount")
        row = _record(mount)
        actual = _block_uuid(row["source"])
        result = _verdict(expected_uuid, actual, row["options"], mount.stat(),
                          export.stat(), Path("/").stat(), os.geteuid())
        if _record(mount) != row or _block_uuid(row["source"]) != actual:
            raise ValueError("mount changed during inspection")
        return result
    except (OSError, RuntimeError, KeyError, TypeError):
        raise ValueError("mount inspection failed") from None
