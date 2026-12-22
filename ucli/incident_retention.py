"""Private Linux-only retention of explicitly supplied validated incident records.

No command execution, collection, telemetry, directory creation or overwrite.
Only owner-controlled quiescent local filesystems with trusted parents.
"""
import json
import os
import secrets
import stat
import sys
from contextlib import ExitStack
from pathlib import Path

from . import incident
from .wiki import pairs


def _directory(path, stack):
    path = Path(path)
    if path.name in ("", ".", ".."):
        raise ValueError("invalid name")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("private directory required")
    return fd, path.name


def _private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
            and 0 < info.st_size <= incident.MAX_BYTES)


def _read(fd, name):
    # Do not open special files, and check again after opening.
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if not _private(before):
        raise ValueError("private regular file required")
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    try:
        initial = os.fstat(child)
        if not _private(initial) or not os.path.samestat(before, initial):
            raise ValueError("source changed")
        with os.fdopen(child, "rb", closefd=False) as stream:
            data = stream.read(incident.MAX_BYTES + 1)
        final = os.fstat(child)
        current = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (not _private(final) or not _private(current) or not os.path.samestat(initial, current)
                or len(data) != initial.st_size or len(data) != final.st_size
                or initial.st_mtime_ns != final.st_mtime_ns or initial.st_ctime_ns != final.st_ctime_ns
                or current.st_mtime_ns != final.st_mtime_ns or current.st_ctime_ns != final.st_ctime_ns):
            raise ValueError("record changed")
        return data
    finally:
        os.close(child)


def _result(ok, status):
    return {"schema_version": 1, "ok": ok, "status": status}


def retain(source, destination, apply=False):
    """Preview or publish an exact copy; never overwrite or print record data."""
    if sys.platform != "linux":
        return _result(False, "unsupported-platform")
    outcome = None
    try:
        with ExitStack() as stack:
            source_fd, source_name = _directory(source, stack)
            dest_fd, dest_name = _directory(destination, stack)
            data = _read(source_fd, source_name)
            incident.check(json.loads(data.decode("utf-8"), object_pairs_hook=pairs))
            try:
                os.stat(dest_name, dir_fd=dest_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return _result(False, "destination-exists")
            if not apply:
                return _result(True, "preview")
            outcome = _publish(dest_fd, dest_name, data)
            return outcome
    except (OSError, ValueError, RecursionError, OverflowError):
        return _after_close_failure(outcome)


def _after_close_failure(outcome):
    # A later directory-close error must never erase possible publication.
    if outcome is None:
        return _result(False, "refused")
    if outcome["ok"]:
        return _result(False, "publication-uncertain")
    return outcome


def _publish(dest_fd, dest_name, data):
    """Internal publisher of already validated private bytes."""
    attempted = False
    cleanup_uncertain = False
    try:
        temporary = ".ucli-incident-" + secrets.token_hex(16)
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=dest_fd)
        try:
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "wb", closefd=False) as stream:
                    stream.write(data)
                    stream.flush()
                os.fsync(fd)
            finally:
                os.close(fd)
            # Atomic no-replace publication within one directory/filesystem.
            # Treat a lost response conservatively; never delete the final name.
            attempted = True
            try:
                os.link(temporary, dest_name, src_dir_fd=dest_fd, dst_dir_fd=dest_fd, follow_symlinks=False)
            except FileExistsError:
                attempted = False
                return _result(False, "destination-exists")
        finally:
            try:
                os.unlink(temporary, dir_fd=dest_fd)
            except OSError:
                cleanup_uncertain = True
                raise
        os.fsync(dest_fd)
        if _read(dest_fd, dest_name) != data:
            raise ValueError("readback mismatch")
        return _result(True, "retained")
    except (OSError, ValueError, RecursionError, OverflowError):
        return _result(False, "publication-uncertain" if attempted else
                       "staging-uncertain" if cleanup_uncertain else "refused")
