"""Fixed Linux AMD64 native mapping probe; observed files, not full closure."""
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from . import runtime_guard

MAX_MAP_BYTES = 1024 * 1024
MAX_FILES = 256

# Fixed standard-library imports only, never candidate or user-supplied code.
PROBE = ("import ssl,hashlib,ctypes,zlib,bz2,lzma,sqlite3,fcntl,resource,"
         "select,subprocess,unicodedata,decimal,sys;"
         "sys.path.insert(0,sys.argv.pop(1));"
         "from ucli.native_guard import snapshot;"
         "import json;print(json.dumps(snapshot(),sort_keys=True))")


def _paths(lines, executable, roots):
    paths = {}
    for line in lines:
        parts = line.split(maxsplit=5)
        if len(parts) < 5:
            raise ValueError("invalid native mapping")
        if len(parts) == 5 or parts[5].startswith("["):
            continue
        path = Path(parts[5])
        if not path.is_absolute() or parts[5].endswith(" (deleted)"):
            raise ValueError("unrecognized native mapping")
        if path != executable and not any(path.is_relative_to(p) for p in roots):
            raise ValueError("native mapping outside qualified roots")
        if path.resolve(strict=True) != path:
            raise ValueError("noncanonical native mapping")
        s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            raise ValueError("native mapping not root-owned or trusted")
        major, minor = (int(p,16) for p in parts[3].split(":"))
        if (os.major(s.st_dev),os.minor(s.st_dev),s.st_ino) != (major,minor,int(parts[4])):
            raise ValueError("native mapping identity mismatch")
        paths[path] = runtime_guard._identity(s)
        if len(paths) > MAX_FILES:
            raise ValueError("native mapping count exceeded")
    if executable not in paths:
        raise ValueError("interpreter mapping missing")
    return paths


def snapshot():
    if sys.platform != "linux":
        raise ValueError("native mapping probe Linux only")
    executable = Path(sys.executable).resolve(strict=True)
    roots = {Path("/usr/lib/x86_64-linux-gnu"),Path("/usr/lib/locale"),
             Path(f"/usr/lib/python{sys.version_info.major}.{sys.version_info.minor}/lib-dynload")}
    with open("/proc/self/maps","rb") as stream:
        raw=stream.read(MAX_MAP_BYTES+1)
    if len(raw)>MAX_MAP_BYTES:
        raise ValueError("native map budget exceeded")
    paths=_paths(raw.decode("utf-8").splitlines(),executable,roots)
    result=runtime_guard._scan(set(paths),set())
    for path, identity in paths.items():
        if runtime_guard._identity(path.lstat()) != identity:
            raise ValueError("native mapped file changed")
    return result


def fingerprint():
    # Fixed probe starts afresh to make observed mapped-file set reproducible.
    # Do not pass the owner's loader or Python injection environment.
    controller=str(Path(__file__).resolve().parents[1])
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8","HOME":"/nonexistent"}
    try:
        p=subprocess.run([sys.executable,"-I","-B","-c",PROBE,controller],
                         env=env,cwd="/",stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         timeout=20,check=True)
        if len(p.stdout)>4096:
            raise ValueError("native fingerprint response too large")
        obj=json.loads(p.stdout)
        if (not isinstance(obj,dict) or set(obj)!={"sha256","entries","bytes"}
                or not isinstance(obj["sha256"],str) or len(obj["sha256"])!=64
                or any(c not in "0123456789abcdef" for c in obj["sha256"])
                or type(obj["entries"]) is not int or not 1<=obj["entries"]<=MAX_FILES
                or type(obj["bytes"]) is not int or not 1<=obj["bytes"]<=runtime_guard.MAX_BYTES):
            raise ValueError("native fingerprint response invalid")
        return obj
    except (OSError,ValueError,subprocess.SubprocessError):
        raise ValueError("fixed native mapping probe refused") from None


def reject_injection_environment():
    if any(k.startswith("LD_") or k in {"GLIBC_TUNABLES","GCONV_PATH","LOCPATH","PYTHONHOME","PYTHONPATH"}
           for k in os.environ):
        raise ValueError("loader or import override environment refused")
