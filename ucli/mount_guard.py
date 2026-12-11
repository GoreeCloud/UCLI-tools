"""Read-only Linux mount admission snapshot; never mounts or writes."""
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import selectors
import time

QUERY_LIMIT = 16384
QUERY_TIMEOUT = 3.0

def _query(command):
    # Linux-only fixed inspection utilities. Bound bytes as they arrive,
    # share one monotonic deadline across read and exit, and do not capture
    # untrusted diagnostic stderr. No shell or inherited input.
    deadline = time.monotonic() + QUERY_TIMEOUT
    process = None
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        data = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise subprocess.TimeoutExpired(command, QUERY_TIMEOUT)
                chunk = os.read(process.stdout.fileno(),
                                min(4096, QUERY_LIMIT - len(data) + 1))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > QUERY_LIMIT:
                    raise ValueError("mount inspection output exceeds bound")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(command, QUERY_TIMEOUT)
        if process.wait(timeout=remaining) != 0:
            raise ValueError("mount inspection unavailable")
        return data.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise ValueError("mount inspection unavailable") from None
    finally:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                # Only the direct owned inspection process, never a shared
                # service or unrelated process group. Reap after refusal.
                try:
                    process.kill()
                    process.wait(timeout=1)
                except (OSError, subprocess.SubprocessError):
                    raise ValueError("mount inspection cleanup unconfirmed") from None

def _directory(value):
    if not isinstance(value, str) or len(value) > 4096 or any(ord(c) < 32 for c in value):
        raise ValueError("invalid directory argument")
    p = Path(value)
    if not p.is_absolute() or p == Path("/") or str(p) != value or p.resolve(strict=True) != p or not p.is_dir():
        raise ValueError("absolute canonical non-root directory required")
    return p

def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate mount evidence field")
        result[key] = value
    return result

def _record(mount):
    try:
        data = json.loads(_query(["/usr/bin/findmnt", "-J", "-M", str(mount),
                                  "-o", "SOURCE,TARGET,OPTIONS,FSROOT,ID"]),
                          object_pairs_hook=_unique_fields)
        if type(data) is not dict or set(data) != {"filesystems"}:
            raise ValueError
        rows = data["filesystems"]
        if type(rows) is not list or len(rows) != 1:
            raise ValueError
        row = rows[0]
        if type(row) is not dict or set(row) != {"source", "target", "options", "fsroot", "id"}:
            raise ValueError
        if (row["target"] != str(mount) or row["fsroot"] != "/"
                or not isinstance(row["options"], str) or not isinstance(row["source"], str)
                or type(row["id"]) is not int or not 0 < row["id"] < 10**20):
            raise ValueError
        return row
    except (ValueError, KeyError, TypeError, IndexError, RecursionError):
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

def _mount_id(fd):
    # Kernel observation tied to the opened directory, not a pathname or
    # device number (bind mounts can share st_dev).
    with open(f"/proc/self/fdinfo/{fd}", "rb") as stream:
        raw = stream.read(4097)
    if len(raw) > 4096:
        raise ValueError("directory mount identity unavailable")
    rows = [line for line in raw.splitlines() if line.startswith(b"mnt_id:")]
    if len(rows) != 1 or not re.fullmatch(rb"mnt_id:[ \t]+[1-9][0-9]{0,19}", rows[0]):
        raise ValueError("directory mount identity unavailable")
    return int(rows[0].split()[1])

def _snapshot(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        return info, _mount_id(fd)
    finally:
        os.close(fd)

def _identity(observation):
    st, mount_id = observation
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, mount_id)

def _verdict(expected, actual, options, mount_stat, export_stat, root_stat, uid, mount_id, export_id, root_id):
    opts = set(options.split(","))
    checks = {
        "expected_uuid": expected == actual,
        "writable": "rw" in opts and "ro" not in opts,
        "safe_mount_flags": {"nodev", "nosuid", "noexec"} <= opts,
        "separate_filesystem": mount_stat.st_dev == export_stat.st_dev != root_stat.st_dev,
        "same_mount_instance": mount_id == export_id != root_id,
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
        paths = (mount, export, Path("/"))
        observations = [_snapshot(path) for path in paths]
        (ms, mid), (es, eid), (rs, rid) = observations
        if row["id"] != mid:
            raise ValueError("mount record does not match opened directory")
        result = _verdict(expected_uuid, actual, row["options"], ms, es, rs,
                          os.geteuid(), mid, eid, rid)
        if (_record(mount) != row or _block_uuid(row["source"]) != actual
                or any(_identity(_snapshot(path)) != _identity(previous)
                       for path, previous in zip(paths, observations))):
            raise ValueError("mount changed during inspection")
        result["checks"]["record_mount_identity"] = True
        return result
    except (OSError, RuntimeError, KeyError, TypeError):
        raise ValueError("mount inspection failed") from None
