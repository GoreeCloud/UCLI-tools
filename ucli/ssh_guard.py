"""Pinned OpenSSH startup file inventory. Not a complete ELF runtime attestation."""
import hashlib, os, re, stat, subprocess, tempfile
from pathlib import Path

EXE = "/usr/bin/ssh-keygen"
LOADER = "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
MAX_BYTES = 64 * 1024 * 1024

def _file(path, expected):
    p = Path(path)
    if not p.is_absolute() or not str(p).startswith("/usr/") or p.resolve(strict=True) != p:
        raise ValueError("noncanonical verifier file")
    for parent in p.parents:
        st = parent.stat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError("untrusted verifier directory")
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022
                or not 0 < st.st_size <= MAX_BYTES):
            raise ValueError("untrusted verifier file")
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        end = os.fstat(f.fileno())
        if (st.st_dev, st.st_ino, st.st_size, st.st_mode, st.st_mtime_ns, st.st_ctime_ns) != (end.st_dev, end.st_ino, end.st_size, end.st_mode, end.st_mtime_ns, end.st_ctime_ns):
            raise ValueError("verifier file changed")
        if expected != {"sha256":digest,"bytes":st.st_size,"mode":oct(stat.S_IMODE(st.st_mode))}:
            raise ValueError("verifier file digest or metadata mismatch")
    return st.st_size

def check(expected):
    if not isinstance(expected, dict) or not 2 <= len(expected) <= 32 or not {EXE,LOADER} <= expected.keys():
        raise ValueError("invalid verifier inventory")
    total = 0
    for path, ref in sorted(expected.items()):
        if (not isinstance(ref,dict) or set(ref)!={"sha256","bytes","mode"}
                or type(ref["bytes"]) is not int or not 0<ref["bytes"]<=MAX_BYTES
                or not isinstance(ref["sha256"],str) or not re.fullmatch("[0-9a-f]{64}",ref["sha256"])
                or not isinstance(ref["mode"],str)):
            raise ValueError("invalid verifier file pin")
        total += ref["bytes"]
        if total > MAX_BYTES:
            raise ValueError("verifier inventory exceeds budget")
        _file(path,ref)
    if os.path.lexists("/etc/ld.so.preload"):
        raise ValueError("loader preload refused")
    if str(Path("/lib64/ld-linux-x86-64.so.2").resolve(strict=True)) != LOADER:
        raise ValueError("loader alias changed")
    with tempfile.TemporaryDirectory() as tmp:
        try:
            with tempfile.TemporaryFile(dir=tmp) as out:
                # Fixed command, only already pinned installed executable and loader.
                result = subprocess.run([LOADER,"--list",EXE],stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,cwd=tmp,timeout=10,env={"PATH":"/usr/bin:/bin","HOME":tmp,"LC_ALL":"C.UTF-8"})
                if result.returncode or out.tell()>65536:
                    raise ValueError("verifier loader inventory refused")
                out.seek(0)
                raw=out.read(65537).decode("ascii")
        except subprocess.SubprocessError:
            raise ValueError("verifier loader inventory refused") from None
    paths={EXE,LOADER}
    for line in raw.splitlines():
        line=line.strip()
        if re.fullmatch(r"linux-vdso.so.1\s+\(0x[0-9a-f]+\)",line):
            continue
        m=re.fullmatch(r"(?:[^ ]+ => )?(/[^ ]+) \(0x[0-9a-f]+\)",line)
        if not m:raise ValueError("invalid loader inventory")
        paths.add(str(Path(m.group(1)).resolve(strict=True)))
    if paths != set(expected):
        raise ValueError("verifier dependency set drift")
    for path,ref in sorted(expected.items()):
        _file(path,ref)
