"""Optional authenticated snapshot encryption; key material is never serialized."""
import os
import stat
from .formats import DocumentError

MAGIC=b"GCDH1"
OVERHEAD=len(MAGIC)+12+16

def load_key(path,root):
    if not os.path.isabs(path):
        raise DocumentError("history key requires an absolute path outside the workspace")
    if os.path.commonpath([os.path.realpath(path),os.path.realpath(root)])==os.path.realpath(root):
        raise DocumentError("history key must be stored outside the workspace")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        s=os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.geteuid() or s.st_nlink!=1 or s.st_mode&0o077:
            raise DocumentError("history key must be an owner-only single-link regular file")
        key=os.read(fd,33)
        if len(key)!=32:
            raise DocumentError("history key must contain exactly 32 random bytes")
        return key
    finally:
        os.close(fd)

def cipher(key):
    if type(key) is not bytes or len(key)!=32:
        raise DocumentError("history key must contain exactly 32 random bytes")
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key)
    except ImportError:
        raise DocumentError("encrypted history requires the optional cryptography dependency") from None

def seal(key,name,raw):
    nonce=os.urandom(12)
    return MAGIC+nonce+cipher(key).encrypt(nonce,raw,MAGIC+name.encode("ascii"))

def open_snapshot(key,name,raw):
    if len(raw)<OVERHEAD or not raw.startswith(MAGIC):
        raise DocumentError("encrypted snapshot integrity failure")
    try:
        return cipher(key).decrypt(raw[len(MAGIC):len(MAGIC)+12],raw[len(MAGIC)+12:],MAGIC+name.encode("ascii"))
    except Exception:
        raise DocumentError("encrypted snapshot authentication failure") from None
