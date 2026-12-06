"""Explicit recovery of embedded source candidates without trusting Office content.

Never alters an original package; even a matching supplied digest does not prove
that embedded source corresponds to the visible Office document.
"""
import base64
import binascii
from pathlib import PurePosixPath
from . import formats as f
from . import office_managed, structured_managed
from .workspace import digest

def extract(ext,raw):
    members=f.archive(raw)
    if ext in office_managed.PARTS:
        part=office_managed.PARTS[ext]
        tag=f"{{{office_managed.NS}}}source"
        attrs={"encoding":"base64"}
    elif ext in structured_managed.TYPES:
        part=structured_managed.PART
        tag=f"{{{structured_managed.NS}}}source"
        attrs={"format":ext,"encoding":"base64"}
    else:
        raise f.DocumentError("source recovery requires a managed Office format")
    try:
        root=f.xml(members[part])
        if root.tag!=tag or root.attrib!=attrs or len(root):
            raise f.DocumentError("invalid embedded source")
        encoded=root.text or ""
        if len(encoded)>4*((f.MAX_TEXT+2)//3):
            raise f.DocumentError("embedded source exceeds limit")
        return f.validate_text(base64.b64decode(encoded,validate=True).decode("utf-8"))
    except (KeyError,ValueError,UnicodeError,binascii.Error,RecursionError):
        raise f.DocumentError("invalid or absent embedded source candidate") from None

def recover(ws,source,target,expected,apply=False,accept_unverified_source=False):
    if type(apply) is not bool or type(accept_unverified_source) is not bool:
        raise f.DocumentError("explicit recovery flags required")
    if apply and not accept_unverified_source:
        raise f.DocumentError("apply requires explicit acceptance of unverified embedded source")
    with ws.lock(True):
        with ws.parent(source) as (fd,name,ext):
            raw=ws.raw(fd,name)
            if digest(raw)!=expected:
                raise f.DocumentError("source package revision conflict")
            text=extract(ext,raw)
            suffix=".txt" if ext in structured_managed.TYPES else ".md"
            data=text.encode("utf-8")
            if digest(ws.raw(fd,name))!=expected:
                raise f.DocumentError("source package revision conflict")
        if PurePosixPath(target).suffix.lower()!=suffix:
            raise f.DocumentError("recovery target must be new "+suffix)
        with ws.parent(target) as (fd,name,ext):
            import os
            try:
                os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise f.DocumentError("recovery target exists")
            result={"path":target,"source_revision":expected,"revision":digest(data),"bytes":len(data),
                    "dry_run":not apply,"source_verified":False,"original_unchanged":True}
            if apply:
                ws.write(fd,name,data)
                if digest(ws.raw(fd,name))!=result["revision"]:
                    raise f.DocumentError("recovery candidate readback failed")
            return result
