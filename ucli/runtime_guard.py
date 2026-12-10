"""Bounded import-tree fingerprint, not complete runtime attestation.

Only known Python installation roots are scanned. No discovery in arbitrary
home directories, no package imports or dependency installation.
"""
import hashlib
import json
import os
import stat
import sys
import sysconfig
from pathlib import Path

MAX_ENTRIES = 20000
MAX_BYTES = 512 * 1024 * 1024

def _trusted(s, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    return kind(s.st_mode) and s.st_uid in (0, os.getuid()) and not s.st_mode & 0o022

def _identity(s):
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)

def _scan(roots, allowed_targets):
    h = hashlib.sha256()
    count = size = 0
    def record(row):
        h.update((json.dumps(row,ensure_ascii=True,separators=(",",":"))+"\n").encode())
    def file(path, target=None):
        nonlocal size
        before = path.lstat()
        if not _trusted(before) or before.st_size > MAX_BYTES-size:
            raise ValueError("runtime file untrusted or budget exceeded")
        fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            opened=os.fstat(f.fileno())
            if _identity(opened)!=_identity(before):
                raise ValueError("runtime file changed")
            digest=hashlib.sha256()
            n=0
            while chunk:=f.read(65536):
                n+=len(chunk)
                if size+n>MAX_BYTES:
                    raise ValueError("runtime byte budget exceeded")
                digest.update(chunk)
            if n!=before.st_size or _identity(os.fstat(f.fileno()))!=_identity(opened):
                raise ValueError("runtime file changed")
        if _identity(path.lstat())!=_identity(before):
            raise ValueError("runtime file changed")
        size+=n
        return [n,digest.hexdigest(),stat.S_IMODE(before.st_mode),before.st_uid]
    def walk(path, relative):
        nonlocal count
        count+=1
        if count>MAX_ENTRIES:
            raise ValueError("runtime entry budget exceeded")
        st=path.lstat()
        if stat.S_ISLNK(st.st_mode):
            if st.st_uid not in (0,os.getuid()):
                raise ValueError("untrusted runtime symlink")
            target=path.resolve(strict=True)
            if not any(target==p or (p.is_dir() and target.is_relative_to(p)) for p in allowed_targets):
                raise ValueError("runtime symlink outside reviewed roots")
            record([relative,"link",os.readlink(path),str(target),file(target)])
            if _identity(path.lstat())!=_identity(st):
                raise ValueError("runtime symlink changed")
        elif stat.S_ISDIR(st.st_mode):
            if not _trusted(st,True):
                raise ValueError("untrusted runtime directory")
            record([relative,"dir",stat.S_IMODE(st.st_mode),st.st_uid])
            for p in sorted(path.iterdir(),key=lambda p:p.name):
                walk(p,relative+"/"+p.name)
            if _identity(path.lstat())!=_identity(st):
                raise ValueError("runtime directory changed")
        else:
            record([relative,"file",file(path)])
    for root in sorted(set(roots),key=str):
        if root.is_symlink():
            raise ValueError("runtime root symlink refused")
        if not root.exists():
            record([str(root),"absent"])
            continue
        if root.resolve(strict=True)!=root:
            raise ValueError("runtime root must be canonical")
        walk(root,str(root))
    return {"sha256":h.hexdigest(),"entries":count,"bytes":size}

def fingerprint():
    """Pin known Debian-style stdlib/site trees; fail on unexpected import paths.

    Controller path is intentionally outside the runtime fingerprint and must be
    independently reviewed. Only the exact controller checkout, test runner
    paths and standard runtime paths may be used by the independent invocation.
    """
    stdlib=Path(sysconfig.get_path("stdlib"))
    ver=f"{sys.version_info.major}.{sys.version_info.minor}"
    base=Path(sys.base_prefix)
    prefix=Path(sys.prefix)
    if base!=Path("/usr") or not stdlib.is_relative_to(base/"lib"):
        raise ValueError("runtime layout not qualified")
    zipfile=base/"lib"/f"python{sys.version_info.major}{sys.version_info.minor}.zip"
    roots={stdlib,zipfile,Path(sysconfig.get_path("purelib")),Path(sysconfig.get_path("platlib"))}
    if prefix==base:
        roots.update((Path("/usr/lib/python3/dist-packages"),Path(f"/usr/local/lib/python{ver}/dist-packages")))
    else:
        roots.add(prefix/"pyvenv.cfg")
    # Reject unreviewed system-site imports from a venv and unexpected startup
    # paths. Controller root is supplied separately by the trusted wrapper.
    runtime_paths={str(p) for p in roots}|{str(stdlib/"lib-dynload")}
    controller=str(Path(__file__).resolve().parents[1])
    if any(p not in runtime_paths and p!=controller for p in sys.path):
        raise ValueError("unexpected runtime import path")
    targets={stdlib,Path("/usr/lib/x86_64-linux-gnu"),Path(f"/etc/python{ver}/sitecustomize.py")}
    targets.update(p for p in roots if p.is_dir())
    result=_scan(roots,targets)
    result["import_paths"]=[p for p in sys.path if p!=controller]
    return result


class RuntimeObservationRefused(ValueError):
    """A bounded runtime observation could not be completed."""


class RuntimeFingerprintMismatch(ValueError):
    """The observed runtime differs from the independent policy."""


def require_runtime(expected, observe):
    """Preserve exact equality and fail closed; never print observed values."""
    try:
        actual = observe()
    except (OSError, ValueError, RecursionError):
        raise RuntimeObservationRefused("launcher runtime observation refused") from None
    if expected != actual:
        raise RuntimeFingerprintMismatch("launcher runtime fingerprint mismatch")
