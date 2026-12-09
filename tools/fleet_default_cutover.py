#!/usr/bin/env python3
"""Independent local launcher transaction. No remote execution or auto-approval.

Run with a separately trusted system Python and reviewed script. Fixed owner
bin names; digest-bound plan and explicit action. Fixture mode cannot target
live bin. No command execution, runtime repinning or package operations.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

if sys.platform=="linux":
    import fcntl

NAMES=("ucli","ucli-managed-preview")
BACKUP="ucli-last-good"
MAX=65536

def digest(b): return hashlib.sha256(b).hexdigest()
def hexdigest(s): return isinstance(s,str) and re.fullmatch(r"[0-9a-f]{64}",s) is not None

def read(fd,name,mode):
    f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(f,"rb") as stream:
        a=os.fstat(stream.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_uid!=os.getuid() or a.st_nlink!=1 or stat.S_IMODE(a.st_mode)!=mode or not 0<a.st_size<=MAX:
            raise ValueError("untrusted file")
        b=stream.read(MAX+1)
        z=os.fstat(stream.fileno())
        if len(b)!=a.st_size or (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):
            raise ValueError("file changed")
        return b

def checked(fd,name,expected,mode=0o700):
    b=read(fd,name,mode)
    if digest(b)!=expected: raise ValueError("digest mismatch")
    return b

def directory(p,private=False):
    if not p.is_absolute() or p.resolve(strict=True)!=p: raise ValueError("canonical directory required")
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    s=os.fstat(fd)
    if s.st_uid!=os.getuid() or s.st_mode&0o022 or (private and stat.S_IMODE(s.st_mode)!=0o700):
        os.close(fd);raise ValueError("untrusted directory")
    return fd

def publish(fd,name,data,replace):
    tmp=".ucli-cutover-"+secrets.token_hex(16)
    f=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700,dir_fd=fd)
    changed=False
    try:
        with os.fdopen(f,"wb") as stream:
            os.fchmod(stream.fileno(),0o700);stream.write(data);stream.flush();os.fsync(stream.fileno())
        if replace: os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
        else: os.link(tmp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False);os.unlink(tmp,dir_fd=fd)
        changed=True
        os.fsync(fd)
    except OSError:
        if changed: raise ValueError("transaction outcome uncertain; inspect before retry") from None
        raise
    finally:
        try:os.unlink(tmp,dir_fd=fd)
        except FileNotFoundError:pass

def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate key")
        result[k]=v
    return result

def execute(plan_dir,expected,action,fixture=False):
    if sys.platform!="linux" or not hexdigest(expected): raise ValueError("Linux and exact plan SHA required")
    home=Path.home().resolve(strict=True);state=home/".local/state"
    root=Path(plan_dir)
    if root.parent!=state or not root.name.startswith("ucli-default-cutover-"):
        raise ValueError("private cutover plan directory required")
    pf=directory(root,True)
    bf=None
    try:
        fcntl.flock(pf,fcntl.LOCK_EX|fcntl.LOCK_NB)
        plan=json.loads(checked(pf,"plan.json",expected,0o600),object_pairs_hook=unique)
        if set(plan)!={"schema_version","kind","host","source_commit","default_sha256","preview_sha256","catalog_sha256","fixture"} or type(plan["schema_version"]) is not int or plan["schema_version"]!=1 or plan["kind"]!="ucli-default-cutover" or plan["host"]!=os.uname().nodename or type(plan["fixture"]) is not bool or plan["fixture"]!=fixture:
            raise ValueError("plan schema, host or mode mismatch")
        if not isinstance(plan["source_commit"],str) or not re.fullmatch(r"[0-9a-f]{40}",plan["source_commit"]):raise ValueError("invalid source commit")
        old,new,cat=(plan[k] for k in ("default_sha256","preview_sha256","catalog_sha256"))
        if not all(hexdigest(x) for x in (old,new,cat)) or old==new:raise ValueError("invalid digest set")
        target=root/"fixture-bin" if fixture else home/".local/bin"
        bf=directory(target,fixture)
        fcntl.flock(bf,fcntl.LOCK_EX|fcntl.LOCK_NB)
        a=read(bf,NAMES[0],0o700);b=checked(bf,NAMES[1],new)
        current=digest(a)
        try: backup=checked(pf,BACKUP,old)
        except FileNotFoundError:backup=None
        if current not in (old,new):raise ValueError("unrecognized current launcher")
        if current==new and backup is None:raise ValueError("selected launcher lacks last-good backup")
        if action=="apply":
            if current!=old or backup is not None:raise ValueError("existing transaction; inspect before retry")
            publish(pf,BACKUP,a,False)
            checked(pf,BACKUP,old)
            checked(bf,NAMES[0],old);checked(bf,NAMES[1],new)
            publish(bf,NAMES[0],b,True)
            current=digest(checked(bf,NAMES[0],new))
        elif action=="rollback":
            if current!=new or backup is None:raise ValueError("no matching rollback state")
            checked(bf,NAMES[0],new);checked(bf,NAMES[1],new)
            publish(bf,NAMES[0],backup,True)
            current=digest(checked(bf,NAMES[0],old))
        elif action!="inspect":raise ValueError("invalid action")
        checked(bf,NAMES[1],new)
        try:checked(pf,BACKUP,old);retained=True
        except FileNotFoundError:retained=False
        return {"schema_version":1,"kind":"ucli-default-cutover-receipt","plan_sha256":expected,"action":action,"fixture":fixture,"active_sha256":current,"last_good_retained":retained,"preview_unchanged":True,"requires_functional_readback":True,"authorization_inferred":False}
    finally:
        if bf is not None:os.close(bf)
        os.close(pf)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("plan_dir");p.add_argument("plan_sha256");p.add_argument("action",choices=("inspect","apply","rollback"));p.add_argument("--fixture",action="store_true")
    a=p.parse_args()
    try:r=execute(a.plan_dir,a.plan_sha256,a.action,a.fixture)
    except (ValueError,OSError,TypeError,KeyError):
        print("Cutover refused or outcome uncertain; inspect retained state before retry.",file=sys.stderr);return 1
    print(json.dumps(r,sort_keys=True));return 0
if __name__=="__main__":raise SystemExit(main())
