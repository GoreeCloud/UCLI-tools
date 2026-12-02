"""Opt-in bounded private revision snapshots; no automatic pruning."""
import contextlib
import os
import re
import stat
import hashlib
from .formats import DocumentError, MAX_FILE

DIRECTORY = ".documentor-history"
MAX_ENTRIES = 128
MAX_BYTES = 64 * 1024 * 1024
HASH = re.compile(r"[0-9a-f]{64}")
ENTRY = re.compile(r"[0-9a-f]{64}-[0-9a-f]{64}")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def filename(path, revision):
    if not isinstance(revision, str) or not HASH.fullmatch(revision):
        raise DocumentError("invalid snapshot revision")
    return sha(path.encode("utf-8")) + "-" + revision


@contextlib.contextmanager
def directory(workspace, create=False):
    if create:
        try:
            os.mkdir(DIRECTORY, mode=0o700, dir_fd=workspace.fd)
            os.fsync(workspace.fd)
        except FileExistsError:
            pass
    try:
        fd = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                     dir_fd=workspace.fd)
    except FileNotFoundError:
        yield None
        return
    try:
        s = os.fstat(fd)
        if s.st_uid != os.geteuid() or s.st_mode & 0o077:
            raise DocumentError("history directory must be private and owner-controlled")
        yield fd
    finally:
        os.close(fd)


def inventory(fd):
    entries = {}
    total = 0
    # scandir avoids materializing a maliciously large directory.
    with os.scandir(fd) as scan:
        for entry in scan:
            if len(entries) >= MAX_ENTRIES:
                raise DocumentError("history entry limit reached; archive snapshots offline")
            if not ENTRY.fullmatch(entry.name):
                raise DocumentError("unexpected history entry; inspect privately")
            s = entry.stat(follow_symlinks=False)
            if (not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid()
                    or s.st_nlink != 1 or s.st_mode & 0o077 or s.st_size > MAX_FILE):
                raise DocumentError("unsafe history entry")
            total += s.st_size
            if total > MAX_BYTES:
                raise DocumentError("history byte limit reached; archive snapshots offline")
            entries[entry.name] = s.st_size
    return entries, total


def save(workspace, path, raw):
    revision = sha(raw)
    name = filename(path, revision)
    with directory(workspace, create=True) as fd:
        entries, total = inventory(fd)
        if name in entries:
            if sha(workspace.raw(fd, name)) != revision:
                raise DocumentError("snapshot integrity failure")
            return revision
        if len(entries) >= MAX_ENTRIES or total + len(raw) > MAX_BYTES:
            raise DocumentError("history quota reached; no document change applied")
        workspace.write(fd, name, raw)
        if sha(workspace.raw(fd, name)) != revision:
            raise DocumentError("snapshot readback failed; no document change applied")
        return revision


def list_for(workspace, path):
    prefix = sha(path.encode("utf-8")) + "-"
    with directory(workspace) as fd:
        if fd is None:
            return []
        entries, _ = inventory(fd)
        return [{"revision": key[len(prefix):], "bytes": entries[key]}
                for key in sorted(entries) if key.startswith(prefix)]


def load(workspace, path, revision):
    with directory(workspace) as fd:
        if fd is None:
            raise DocumentError("snapshot not found")
        entries, _ = inventory(fd)
        name = filename(path, revision)
        if name not in entries:
            raise DocumentError("snapshot not found")
        raw = workspace.raw(fd, name)
        if sha(raw) != revision:
            raise DocumentError("snapshot integrity failure")
        return raw
