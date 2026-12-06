"""Non-destructive encrypted history rekey to a separate empty workspace.

The old history and key remain valid. A private staged directory is published
only after all ciphertexts have been verified with the new key. Linux
renameat2 NOREPLACE is required; no unsafe fallback.
"""
import ctypes
import errno
import fcntl
import hmac
import os
import secrets
from . import history
from .history_crypto import cipher, seal, open_snapshot
from .formats import DocumentError

def publish(fd,stage,target):
    libc=ctypes.CDLL(None,use_errno=True)
    rename=getattr(libc,"renameat2",None)
    if rename is None:
        raise DocumentError("atomic create-only directory publication unavailable")
    rename.argtypes=(ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint)
    rename.restype=ctypes.c_int
    if rename(fd,os.fsencode(stage),fd,os.fsencode(target),1)!=0:
        code=ctypes.get_errno()
        if code in (errno.ENOSYS,errno.EINVAL,errno.EOPNOTSUPP):
            raise DocumentError("atomic create-only directory publication unavailable")
        raise OSError(code,"history publication failed")

def rekey(source,destination,new_key,apply=False):
    if type(apply) is not bool or source.history_key is None:
        raise DocumentError("rekey requires encrypted source history")
    cipher(new_key)
    if hmac.compare_digest(source.history_key,new_key):
        raise DocumentError("new history key must differ")
    a,b=os.fstat(source.fd),os.fstat(destination.fd)
    if (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) or b.st_mode&0o077:
        raise DocumentError("destination must be a separate private workspace")
    # CLI also rejects nested roots. Nonblocking destination lock avoids
    # deadlock with another operation acquiring the same roots in reverse.
    with source.lock():
        try:
            fcntl.flock(destination.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise DocumentError("destination workspace busy") from None
        try:
            with os.scandir(destination.fd) as scan:
                if next(scan,None) is not None:
                    raise DocumentError("destination workspace must be empty")
            with history.directory(source) as src:
                if src is None:
                    raise DocumentError("no encrypted history to rotate")
                entries,total=history.inventory(src)
                if not entries:
                    raise DocumentError("no encrypted snapshots to rotate")
                history.check_encrypted(source,src,entries)
                result={"dry_run":not apply,"entries":len(entries),"stored_bytes":total,
                        "source_preserved":True,"published":False}
                if not apply:
                    return result
                stage=".documentor-rekey-"+secrets.token_hex(16)
                os.mkdir(stage,0o700,dir_fd=destination.fd)
                fd=os.open(stage,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=destination.fd)
                published=False
                try:
                    for name in sorted(entries):
                        raw=history.decoded(source,src,name)
                        stored=seal(new_key,name,raw)
                        destination.write(fd,name,stored)
                        decoded=open_snapshot(new_key,name,destination.raw(fd,name))
                        if decoded!=raw or history.sha(decoded)!=name[-64:]:
                            raise DocumentError("rotated snapshot verification failed")
                    copied,size=history.inventory(fd)
                    if copied!=entries or size!=total:
                        raise DocumentError("rotated history inventory mismatch")
                    os.fsync(fd)
                    publish(destination.fd,stage,history.ENCRYPTED_DIRECTORY)
                    published=True
                    os.fsync(destination.fd)
                    result["published"]=True
                    return result
                finally:
                    # Only remove our private incomplete staging files. If a
                    # crash occurs, an unpublished hidden staging directory
                    # remains and blocks retry until reviewed by the owner.
                    if not published:
                        for name in os.listdir(fd):
                            os.unlink(name,dir_fd=fd)
                    os.close(fd)
                    if not published:
                        os.rmdir(stage,dir_fd=destination.fd)
                        os.fsync(destination.fd)
        finally:
            fcntl.flock(destination.fd,fcntl.LOCK_UN)
