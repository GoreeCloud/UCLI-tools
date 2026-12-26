"""Bounded file inspection and non-overwriting operations."""
import hashlib
import os
import stat
from pathlib import Path

LIMIT = 10000
BYTE_LIMIT = 256 * 1024 * 1024

def inspect(path):
    p = Path(path)
    s = p.lstat()
    return {"path": str(p), "bytes": s.st_size, "mode": oct(stat.S_IMODE(s.st_mode)),
            "kind": "symlink" if stat.S_ISLNK(s.st_mode) else "file" if stat.S_ISREG(s.st_mode)
            else "directory" if stat.S_ISDIR(s.st_mode) else "special"}

def regular(path):
    p = Path(path)
    s = p.lstat()
    if not stat.S_ISREG(s.st_mode):
        raise ValueError("expected a regular file, not a link or special file")
    return p, s

def open_regular(path, expected):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(expected, actual):
            raise ValueError("file changed before opening")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

def _fingerprint(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def _reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) &
                getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))

def digest(path):
    p, s = regular(path)
    if _reparse(s):
        raise ValueError("reparse point is not a stable regular file")
    if s.st_size > BYTE_LIMIT:
        raise ValueError("file exceeds 256 MiB alpha limit")
    h = hashlib.sha256()
    total = 0
    with open_regular(p,s) as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or not os.path.samestat(s, opened)
                or s.st_size != opened.st_size or _reparse(opened)):
            raise ValueError("file changed before hashing")
        while chunk := stream.read(min(65536, BYTE_LIMIT-total+1)):
            total += len(chunk)
            if total > BYTE_LIMIT:
                raise ValueError("file grew beyond alpha limit")
            h.update(chunk)
        after = os.fstat(stream.fileno())
        final = p.lstat()
        # Windows descriptor/path timestamps can differ; compare within APIs.
        if (total != opened.st_size or _fingerprint(after) != _fingerprint(opened)
                or _fingerprint(final) != _fingerprint(s)
                or not os.path.samestat(final, after) or _reparse(after) or _reparse(final)):
            raise ValueError("file changed during hashing")
    return {"path": str(p), "bytes": total, "sha256": h.hexdigest()}


def walk(root, skip=()):
    p = Path(root)
    if p.is_symlink() or not p.is_dir():
        raise ValueError("expected a real directory")
    count = 0
    def fail(error):
        raise error
    for parent, dirs, names in os.walk(p, followlinks=False, onerror=fail):
        dirs[:] = sorted(d for d in dirs if d not in skip and not (Path(parent)/d).is_symlink())
        count += len(dirs) + len(names)
        if count > LIMIT:
            raise ValueError("tree exceeds 10000 entries")
        for name in sorted(names):
            f = Path(parent)/name
            s = f.lstat()
            if stat.S_ISREG(s.st_mode):
                yield f, s

def find(root, pattern):
    import fnmatch
    return [str(f) for f, _ in walk(root) if fnmatch.fnmatchcase(f.name, pattern)]

def usage(root):
    rows = [(str(f), s.st_size) for f,s in walk(root)]
    return {"files": len(rows), "logical_bytes": sum(n for _,n in rows),
            "largest": [{"path":p,"bytes":n} for p,n in sorted(rows,key=lambda x:(-x[1],x[0]))[:20]]}

def duplicates(root):
    sizes = {}
    for f,s in walk(root):
        sizes.setdefault(s.st_size,[]).append(f)
    budget = sum(n*len(ps) for n,ps in sizes.items() if len(ps)>1)
    if budget > BYTE_LIMIT:
        raise ValueError("duplicate scan exceeds 256 MiB hashing budget")
    groups = {}
    for n, ps in sizes.items():
        if len(ps)>1:
            for p in ps:
                key = (n,digest(p)["sha256"])
                groups.setdefault(key,[]).append(str(p))
    return [{"bytes":n,"sha256":h,"paths":ps} for (n,h),ps in sorted(groups.items()) if len(ps)>1]

def compare(a,b):
    x,y = digest(a),digest(b)
    return {"identical": x["bytes"]==y["bytes"] and x["sha256"]==y["sha256"],"left":x,"right":y}

def copy(src,dst,apply=False):
    p,s = regular(src)
    target = Path(dst)
    if os.path.lexists(target):
        raise FileExistsError("destination already exists")
    if s.st_size > BYTE_LIMIT:
        raise ValueError("file exceeds 256 MiB alpha limit")
    if not target.parent.is_dir() or target.parent.is_symlink():
        raise ValueError("destination parent must be an existing real directory")
    if not apply:
        return {"status":"preview","source":str(p),"destination":str(target),"bytes":s.st_size}
    # Exclusive create: no overwrite or automatic permission replication.
    with open_regular(p,s) as source:
        fd = os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
        try:
            with os.fdopen(fd,"wb") as out:
                total = 0
                while chunk := source.read(65536):
                    total += len(chunk)
                    if total > BYTE_LIMIT:
                        raise ValueError("file grew beyond alpha limit")
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            if total != s.st_size:
                raise ValueError("source size changed; inspect destination before use")
        except BaseException:
            # No automatic unlink: do not risk deleting a replaced path.
            raise ValueError("copy interrupted; incomplete destination may exist; inspect manually")
    return {"status":"copied","destination":str(target),"bytes":total}
