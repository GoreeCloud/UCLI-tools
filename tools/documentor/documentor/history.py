"""Opt-in bounded private revision snapshots; no automatic pruning."""
import contextlib
import os
import re
import stat
import hashlib
from .formats import DocumentError, MAX_FILE

DIRECTORY = ".documentor-history"
ENCRYPTED_DIRECTORY = ".documentor-history-encrypted-v1"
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
    encrypted=workspace.history_key is not None
    active=ENCRYPTED_DIRECTORY if encrypted else DIRECTORY
    other=DIRECTORY if encrypted else ENCRYPTED_DIRECTORY
    try:
        os.stat(other,dir_fd=workspace.fd,follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise DocumentError("history mode conflict; preserve existing history and use a separately qualified workspace")
    if create:
        try:
            os.mkdir(active, mode=0o700, dir_fd=workspace.fd)
            os.fsync(workspace.fd)
        except FileExistsError:
            pass
    try:
        fd = os.open(active, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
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


def decoded(workspace,fd,name):
    raw=workspace.raw(fd,name)
    if workspace.history_key is not None:
        from .history_crypto import open_snapshot
        raw=open_snapshot(workspace.history_key,name,raw)
    if sha(raw)!=name[-64:]:
        raise DocumentError("snapshot integrity failure")
    return raw


def check_encrypted(workspace,fd,entries):
    if workspace.history_key is not None:
        # Validate every existing entry before accepting a new key or mutation.
        # Inventory bounds the aggregate I/O to 64 MiB.
        for name in entries:
            decoded(workspace,fd,name)


def save(workspace, path, raw):
    revision = sha(raw)
    name = filename(path, revision)
    with directory(workspace, create=True) as fd:
        entries, total = inventory(fd)
        check_encrypted(workspace,fd,entries)
        if name in entries:
            decoded(workspace,fd,name)
            return revision
        if workspace.history_key is not None:
            from .history_crypto import seal,OVERHEAD
            if len(raw)>MAX_FILE-OVERHEAD:
                raise DocumentError("snapshot too large for encrypted history")
            stored=seal(workspace.history_key,name,raw)
        else:
            stored=raw
        if len(entries) >= MAX_ENTRIES or total + len(stored) > MAX_BYTES:
            raise DocumentError("history quota reached; no document change applied")
        workspace.write(fd, name, stored)
        if sha(decoded(workspace,fd,name)) != revision:
            raise DocumentError("snapshot readback failed; no document change applied")
        return revision


def list_for(workspace, path):
    prefix = sha(path.encode("utf-8")) + "-"
    with directory(workspace) as fd:
        if fd is None:
            return []
        entries, _ = inventory(fd)
        check_encrypted(workspace,fd,entries)
        from .history_crypto import OVERHEAD
        return [{"revision": key[len(prefix):], "bytes": entries[key]-(OVERHEAD if workspace.history_key is not None else 0)}
                for key in sorted(entries) if key.startswith(prefix)]


def load(workspace, path, revision):
    with directory(workspace) as fd:
        if fd is None:
            raise DocumentError("snapshot not found")
        entries, _ = inventory(fd)
        name = filename(path, revision)
        if name not in entries:
            raise DocumentError("snapshot not found")
        return decoded(workspace,fd,name)
