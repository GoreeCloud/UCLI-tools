"""Read-only Debian-family evidence for the fixed SandboxLab runtime.

Run with /usr/bin/python3 -I -B -S tools/sandbox_runtime_evidence.py
on an authorized fixture host. Redirect stdout to a private file if retained.
Installed-file continuity evidence, not authenticated upstream provenance,
an SBOM, dependency closure, or an execution admission mechanism.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

CORE = {
    "/usr/bin/bwrap":"bubblewrap",
    "/usr/bin/systemd-run":"systemd",
    "/usr/bin/systemctl":"systemd",
    "/usr/bin/setpriv":"util-linux",
    **{"/usr/bin/"+name:"coreutils" for name in
       ("env","sort","uniq","wc","head","tail","sha256sum","base64")},
    "/usr/bin/python3":None,
}
BROWSER = {"/usr/lib/chromium/chromium":"chromium"}
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?\Z")
MAX_BINARY = 512*1024*1024
ENV = {"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"}


def identity(s):
    return s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns


def trusted_path(path):
    p=Path(path)
    if not p.is_absolute():
        raise ValueError("absolute runtime path required")
    original=p.lstat()
    if original.st_uid!=0:
        raise ValueError("runtime path owner")
    resolved=p.resolve(strict=True)
    for current in set(p.parents)|set(resolved.parents):
        info=current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
            raise ValueError("runtime parent")
    info=resolved.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o6022
            or not info.st_mode&0o100 or not 0<info.st_size<=MAX_BINARY):
        raise ValueError("runtime executable")
    return resolved,identity(original),identity(info)


def fingerprint(path):
    resolved,before,expected=trusted_path(path)
    h=hashlib.sha256()
    total=0
    with os.fdopen(os.open(resolved,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
        if identity(os.fstat(stream.fileno()))!=expected:
            raise ValueError("runtime changed")
        while True:
            chunk=stream.read(1024*1024)
            if not chunk:
                break
            total+=len(chunk)
            if total>MAX_BINARY:
                raise ValueError("runtime size")
            h.update(chunk)
        if identity(os.fstat(stream.fileno()))!=expected:
            raise ValueError("runtime changed")
    if trusted_path(path)!=(resolved,before,expected) or total!=expected[4]:
        raise ValueError("runtime changed")
    return {"resolved":str(resolved),"sha256":h.hexdigest(),"bytes":total}


def command(args,timeout=10):
    result=subprocess.run(args,stdin=subprocess.DEVNULL,capture_output=True,
                          cwd="/",env=ENV,timeout=timeout,check=False)
    if result.returncode or result.stderr or len(result.stdout)>65536:
        raise ValueError("package query refused")
    return result.stdout.decode("utf-8")


def owner(path):
    line=command(["/usr/bin/dpkg-query","-S",path]).strip()
    pkg,sep,actual=line.partition(": ")
    if not sep or not PACKAGE.fullmatch(pkg) or actual!=path:
        raise ValueError("ambiguous package ownership")
    return pkg


def package_record(pkg):
    if not PACKAGE.fullmatch(pkg):
        raise ValueError("invalid package identity")
    fmt="-f="+"\t".join("$"+"{"+name+"}" for name in
                      ("db:Status-Status","Package","Version","Architecture"))+"\n"
    fields=command(["/usr/bin/dpkg-query","-W",fmt,pkg]).strip().split("\t")
    if len(fields)!=4 or fields[0]!="installed" or fields[1]!=pkg.split(":")[0] or not all(fields):
        raise ValueError("package not installed")
    if command(["/usr/bin/dpkg","-V",pkg],timeout=60):
        raise ValueError("package database mismatch")
    return {"name":fields[1],"version":fields[2],"architecture":fields[3],
            "database_integrity_checked":True}


def collect(profile):
    if sys.platform!="linux" or os.getuid()==0 or profile not in ("core","system-browser"):
        raise ValueError("non-root Debian-family Linux required")
    for path in ("/usr/bin/dpkg","/usr/bin/dpkg-query"):
        trusted_path(path)
    paths=dict(CORE)
    if profile=="system-browser":
        paths.update(BROWSER)
    binaries={}
    packages=set()
    for path,expected in sorted(paths.items()):
        result=fingerprint(path)
        pkg=owner(result["resolved"])
        if expected is None:
            m=re.fullmatch(r"/usr/bin/python(3\.[0-9]{1,2})",result["resolved"])
            if not m or pkg.split(":")[0]!="python"+m[1]+"-minimal":
                raise ValueError("unexpected Python package")
            packages.update(("libpython"+m[1]+"-minimal","libpython"+m[1]+"-stdlib"))
        elif pkg.split(":")[0]!=expected:
            raise ValueError("unexpected package owner")
        packages.add(pkg)
        binaries[path]=dict(result,package=pkg)
    if profile=="system-browser":
        packages.add("chromium-common")
    records={p:package_record(p) for p in sorted(packages)}
    for path,row in binaries.items():
        if dict(fingerprint(path),package=owner(row["resolved"]))!=row:
            raise ValueError("runtime drift during observation")
    return {"schema_version":1,"status":"complete","profile":profile,
            "binaries":binaries,"packages":records,"upstream_authenticated":False,
            "full_dependency_closure_verified":False,"vulnerability_qualification":False,
            "signature_verified":False,"production_authorized":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile",choices=("core","system-browser"),default="core")
    args=parser.parse_args()
    try:
        result=collect(args.profile)
    except (OSError,ValueError,subprocess.SubprocessError):
        print(json.dumps({"schema_version":1,"status":"unavailable-or-refused",
                          "production_authorized":False}))
        return 1
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
