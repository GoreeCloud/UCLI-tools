"""Bounded copy-only inputs for the reviewed local sandbox profile.

Source must be a quiescent, owner-curated, non-secret private directory.
This is not a secret scanner, atomic snapshot, or adversarial filesystem walker.
"""
import os
import re
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

MAX_ENTRIES = 128
MAX_BYTES = 4 * 1024 * 1024
MAX_DEPTH = 8

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,
            s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _directory_flags():
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

def _open_root(root):
    if sys.platform != "linux" or os.geteuid() == 0:
        raise ValueError("private workspace requires non-root Linux")
    if not isinstance(root,str) or not root.startswith("/") or len(root)>4096:
        raise ValueError("workspace must be an absolute private directory")
    parts = root.split("/")[1:]
    if any(x in ("", ".", "..") for x in parts) or root == str(Path.home()):
        raise ValueError("select a dedicated private workspace, not home or root")
    fd = os.open("/",_directory_flags())
    try:
        for name in parts:
            child = os.open(name,_directory_flags(),dir_fd=fd)
            os.close(fd)
            fd = child
        s = os.fstat(fd)
        if s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) & 0o077:
            raise ValueError("workspace root must be owned by caller and owner-only")
        return fd
    except BaseException:
        os.close(fd)
        raise

def _name_ok(name):
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}",name))

def _copy(fd, dest, budget, device, depth=0):
    if depth > MAX_DEPTH:
        raise ValueError("workspace depth limit")
    initial = os.fstat(fd)
    with os.scandir(fd) as entries:
        for entry in entries:
            name = entry.name
            budget["entries"] += 1
            if budget["entries"] > MAX_ENTRIES:
                raise ValueError("workspace entry limit")
            if not _name_ok(name):
                raise ValueError("hidden or unsupported workspace name")
            before = os.stat(name,dir_fd=fd,follow_symlinks=False)
            if before.st_dev != device or before.st_uid != os.getuid() or before.st_mode & 0o022:
                raise ValueError("workspace entry ownership, device or permissions denied")
            target = dest/name
            if stat.S_ISDIR(before.st_mode):
                child = os.open(name,_directory_flags(),dir_fd=fd)
                try:
                    if _identity(os.fstat(child)) != _identity(before):
                        raise ValueError("workspace directory changed")
                    target.mkdir(mode=0o700)
                    _copy(child,target,budget,device,depth+1)
                finally:
                    os.close(child)
            elif stat.S_ISREG(before.st_mode) and before.st_nlink == 1:
                if before.st_size > MAX_BYTES-budget["bytes"]:
                    raise ValueError("workspace byte limit")
                source = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                try:
                    opened = os.fstat(source)
                    if _identity(opened) != _identity(before):
                        raise ValueError("workspace file changed")
                    size = 0
                    with target.open("xb") as out:
                        os.fchmod(out.fileno(),0o600)
                        while True:
                            data = os.read(source,min(65536,MAX_BYTES-budget["bytes"]-size+1))
                            if not data: break
                            size += len(data)
                            if budget["bytes"]+size > MAX_BYTES:
                                raise ValueError("workspace byte limit")
                            out.write(data)
                    if size != before.st_size or _identity(os.fstat(source)) != _identity(opened):
                        raise ValueError("workspace file changed")
                    budget["bytes"] += size
                    budget["files"] += 1
                finally:
                    os.close(source)
            else:
                raise ValueError("workspace links and special files denied")
            if _identity(os.stat(name,dir_fd=fd,follow_symlinks=False)) != _identity(before):
                raise ValueError("workspace entry changed")
    if _identity(os.fstat(fd)) != _identity(initial):
        raise ValueError("workspace directory changed")

@contextmanager
def snapshot(root):
    fd = None
    try:
        fd = _open_root(root)
        with tempfile.TemporaryDirectory(prefix="ucli-sandbox-input-",dir="/tmp") as stage:
            dest = Path(stage)/"input"
            dest.mkdir(mode=0o700)
            budget = {"entries":0,"files":0,"bytes":0}
            _copy(fd,dest,budget,os.fstat(fd).st_dev)
            os.close(fd)
            fd = None
            yield str(dest), budget
    except OSError:
        # Never reflect host paths from OS errors.
        raise ValueError("workspace snapshot or cleanup failed") from None
    finally:
        if fd is not None: os.close(fd)
