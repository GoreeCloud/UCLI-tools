"""Private local byte export with no host destination mount.

Reviewed output only. Not a content safety scanner or secure erasure feature.
"""
import hashlib
import os
import re
import uuid
from contextlib import contextmanager
from . import sandbox_workspace

@contextmanager
def destination(root, path, wheel=False):
    fd = None
    try:
        if not isinstance(path,str) or not path.startswith("/") or len(path)>4096:
            raise ValueError("export requires absolute destination")
        parent,name = path.rsplit("/",1)
        pattern = (r"[a-z][a-z0-9_]{0,47}-(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})-py3-none-any\.whl" if wheel
                   else r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,119}\.bin")
        if not re.fullmatch(pattern,name):
            raise ValueError("unsupported export destination filename")
        if not isinstance(root,str) or not root.startswith("/") or os.path.commonpath([root,parent]) == root:
            raise ValueError("destination must be outside the source tree")
        fd = sandbox_workspace._open_root(parent)
        try:
            os.stat(name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("export destination already exists")
        yield fd,name
    except OSError:
        raise ValueError("private export destination unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)

def publish(fd,name,data):
    if not isinstance(data,bytes) or not 0 < len(data) < 65536:
        raise ValueError("export requires nonempty bounded byte output")
    temp = ".ucli-export-"+uuid.uuid4().hex
    opened = False
    linked = False
    try:
        handle = os.open(temp,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        opened = True
        with os.fdopen(handle,"w+b") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.seek(0)
            if f.read(len(data)+1) != data:
                raise ValueError("export staging verification failed")
        # Atomic no-replace publication, only after byte readback.
        os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
        linked = True
        os.unlink(temp,dir_fd=fd)
        opened = False
        os.fsync(fd)
        return {"created":True,"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"mode":"0600"}
    except OSError:
        if linked:
            raise ValueError("export published but durability or cleanup unconfirmed; inspect destination") from None
        raise ValueError("export publication failed; destination not overwritten") from None
    finally:
        if opened:
            try:
                os.unlink(temp,dir_fd=fd)
            except OSError:
                # Do not remove any unrelated path or published file.
                raise ValueError("private export staging cleanup unconfirmed") from None
