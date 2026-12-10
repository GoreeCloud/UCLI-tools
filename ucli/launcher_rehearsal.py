"""Owner-private launcher migration rehearsal; never modifies installed bin directories."""
import hashlib
import os
import secrets
import stat
from pathlib import Path

from . import selection

LIMIT=65536
ACTIVE="ucli"
PREVIEW="ucli-managed-preview"
BACKUP="ucli-last-good"

def _read(fd,name):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(f,"rb") as stream:
        s=os.fstat(stream.fileno())
        if not selection._private(s) or stat.S_IMODE(s.st_mode)!=0o700 or s.st_size>LIMIT:
            raise ValueError("invalid private launcher fixture")
        raw=stream.read(LIMIT+1)
        end=os.fstat(stream.fileno())
        if len(raw)>LIMIT or (s.st_size,s.st_mtime_ns,s.st_ctime_ns)!=(end.st_size,end.st_mtime_ns,end.st_ctime_ns):
            raise ValueError("launcher fixture changed")
    return raw

def _sha(raw):return hashlib.sha256(raw).hexdigest()

def _checked(fd,name,digest):
    data=_read(fd,name)
    if _sha(data)!=digest:raise ValueError("launcher digest mismatch")
    return data

def _temp(fd,data):
    name=".launcher-"+secrets.token_hex(16)
    f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700,dir_fd=fd)
    try:
        with os.fdopen(f,"wb") as stream:
            os.fchmod(stream.fileno(),0o700)
            stream.write(data);stream.flush();os.fsync(stream.fileno())
    except BaseException:
        os.unlink(name,dir_fd=fd)
        raise
    return name

def _publish(fd,name,data,replace):
    tmp=_temp(fd,data)
    published=False
    try:
        if replace:
            os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
        else:
            os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
            os.unlink(tmp,dir_fd=fd)
        published=True
        os.fsync(fd)
    except OSError:
        if published:raise ValueError("launcher transaction outcome uncertain; inspect before retry") from None
        raise
    finally:
        try:os.unlink(tmp,dir_fd=fd)
        except FileNotFoundError:pass

def _scope(root):
    # Deliberately limited to explicit rehearsal directories, no ~/.local/bin
    # or installed product paths. This is a local-owner scope guard, not a sandbox.
    state=(Path.home()/".local/state").resolve(strict=True)
    if root.parent!=state or not root.name.startswith("ucli-launcher-rehearsal-"):
        raise ValueError("private rehearsal workspace required")

def _change(workspace,old_sha,new_sha,apply,rollback):
    if not selection._hex(old_sha,64) or not selection._hex(new_sha,64) or old_sha==new_sha:
        raise ValueError("distinct expected launcher digests required")
    with selection._locked(workspace) as (root,fd):
        _scope(root)
        active=_checked(fd,ACTIVE,new_sha if rollback else old_sha)
        candidate=_checked(fd,PREVIEW,new_sha)
        try:backup=_checked(fd,BACKUP,old_sha)
        except FileNotFoundError:backup=None
        if rollback and backup is None:raise ValueError("last-good launcher absent")
        if not rollback and backup is not None:raise ValueError("existing backup; inspect rehearsal before retry")
        if apply:
            if not rollback:
                _publish(fd,BACKUP,active,False)
                _checked(fd,BACKUP,old_sha)
            _checked(fd,ACTIVE,new_sha if rollback else old_sha)
            _publish(fd,ACTIVE,backup if rollback else candidate,True)
            _checked(fd,ACTIVE,old_sha if rollback else new_sha)
            _checked(fd,BACKUP,old_sha)
            _checked(fd,PREVIEW,new_sha)
        return {"schema_version":1,"kind":"ucli-launcher-rehearsal","operation":"rollback" if rollback else "switch",
                "applied":apply,"active_sha256":(old_sha if rollback else new_sha) if apply else (new_sha if rollback else old_sha),
                "last_good_retained":apply or backup is not None,"production_authorized":False,"remote_execution_allowed":False}

def switch(workspace,old_sha,new_sha,apply=False):return _change(workspace,old_sha,new_sha,apply,False)
def rollback(workspace,old_sha,new_sha,apply=False):return _change(workspace,old_sha,new_sha,apply,True)
