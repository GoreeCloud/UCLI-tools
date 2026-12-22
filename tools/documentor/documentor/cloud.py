"""Owner-local adapter to the existing gc-opencloud-mcp, not a credential client."""
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from .formats import DocumentError, validate_text, validate_plain, replace_once, line_endings, MAX_PLAIN, MAX_TEXT
from .helper_io import exchange
from .jsonutil import strict_json
from . import __version__

MAX_CLOUD = MAX_PLAIN
PAGE = 4096
MAX_PATCH = 16384  # JSON escaping can expand the helper frame
STRONG_ETAG = re.compile(r'"[^"\r\n]{1,250}"')


def validate_cloud_text(text, *, allow_split_crlf=False):
    """Validate cloud text without normalizing the returned bytes.

    A nonfinal page may end halfway through a CRLF pair. The full read
    validates the assembled text; standalone page reads check the next page.
    The ordinary format validator remains strict for other formats.
    """
    return validate_plain(text, limit=MAX_CLOUD, allow_split_crlf=allow_split_crlf)


def path_check(path):
    if (not isinstance(path,str) or len(path)>1024 or "\\" in path
            or any(ord(c)<32 for c in path)
            or any(not p or p.startswith(".") for p in path.split("/"))
            or Path(path).suffix.lower() not in (".md",".txt")):
        raise DocumentError("OpenCloud bridge requires an exact relative Markdown/text path")


def helper_check(helper):
    p = Path(helper)
    if not p.is_absolute():
        raise DocumentError("OpenCloud helper must be an absolute trusted executable")
    real = p.resolve(strict=True)
    s = real.stat()
    if (not stat.S_ISREG(s.st_mode) or s.st_uid not in (0,os.geteuid())
            or s.st_mode & 0o022 or not os.access(real,os.X_OK)):
        raise DocumentError("OpenCloud helper is not owner-controlled")
    for parent in real.parents:
        info = parent.stat()
        if info.st_uid not in (0,os.geteuid()) or info.st_mode & 0o022:
            raise DocumentError("OpenCloud helper ancestry is not trusted")
    return str(real)


def directory_check(path):
    if path == ".":
        return
    if (not isinstance(path,str) or len(path)>1024 or "\\" in path
            or any(ord(c)<32 for c in path)
            or any(not x or x.startswith(".") for x in path.split("/"))):
        raise DocumentError("OpenCloud directory requires an exact relative path")


def call(helper,path,name,args,writable=False,create=False,directory=False):
    if directory:
        directory_check(path)
        if writable or create or name!="opencloud_list_directory":
            raise DocumentError("invalid directory operation")
    else:
        path_check(path)
    command=[helper_check(helper),"--allow-directory" if directory else "--allow-path",path]
    if writable:
        command.append("--allow-write")
    if create:
        if not writable or name!="opencloud_create":
            raise DocumentError("invalid creation operation")
        command.append("--allow-nonatomic-create")
    msgs=[
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"goreecloud-documentor","version":__version__}}},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}},
    ]
    try:
        request=("\n".join(json.dumps(m) for m in msgs)+"\n").encode("utf-8")
        rows=[strict_json(line) for line in exchange(command,request).removesuffix("\n").split("\n")]
        if len(rows)!=2:
            raise ValueError("invalid response")
        for row,expected_id in zip(rows,(1,2)):
            if (type(row) is not dict or set(row)!={"jsonrpc","id","result"}
                    or row["jsonrpc"]!="2.0" or type(row["id"]) is not int
                    or row["id"]!=expected_id or type(row["result"]) is not dict):
                raise ValueError("invalid response envelope")
        init=rows[0]["result"]
        server=init.get("serverInfo")
        if (type(server) is not dict or server.get("name")!="goreecloud-opencloud-owner-local"
                or init.get("protocolVersion")!="2025-06-18"
                or type(init.get("capabilities")) is not dict):
            raise ValueError("unexpected adapter")
        result=rows[1]["result"]
        if result.get("isError",False) is not False:
            raise ValueError("adapter rejected request")
        content=result.get("content")
        if (type(content) is not list or len(content)!=1 or type(content[0]) is not dict
                or content[0].get("type")!="text" or type(content[0].get("text")) is not str):
            raise ValueError("invalid adapter content")
        data=strict_json(content[0]["text"])
        if type(data) is not dict:
            raise ValueError("invalid data")
        return data
    except (subprocess.SubprocessError,ValueError,KeyError,IndexError,TypeError,OSError,RecursionError) as exc:
        raise DocumentError("OpenCloud adapter failed or result uncertain; read back before retry") from None


def metadata(data):
    try:
        etag, identity, revision, size = (data[k] for k in ("etag","file_id","sha256","size"))
        if (type(size) is not int or not 0 <= size <= MAX_CLOUD
                or type(revision) is not str or not re.fullmatch(r"[0-9a-f]{64}",revision)
                or type(etag) is not str or not STRONG_ETAG.fullmatch(etag)
                or type(identity) is not str or not identity or len(identity)>1024):
            raise ValueError("invalid remote revision")
        return {"revision":revision,"etag":etag,"file_id":identity,"size":size}
    except (KeyError,ValueError,TypeError) as exc:
        raise DocumentError("OpenCloud text or revision metadata is unsupported") from exc


def stat_document(helper,path):
    data=call(helper,path,"opencloud_stat",{"path":path})
    meta=metadata(data)
    chars=data.get("characters")
    if type(chars) is not int or not 0 <= chars <= meta["size"]:
        raise DocumentError("invalid OpenCloud character count")
    return {**meta,"characters":chars}


def pinned_page(helper,path,meta,offset):
    if type(offset) is not int or not 0 <= offset <= meta["characters"]:
        raise DocumentError("offset outside document")
    data=call(helper,path,"opencloud_read_page",{"path":path,"offset":str(offset),"etag":meta["etag"],"file_id":meta["file_id"]})
    if metadata(data)!={k:meta[k] for k in ("revision","etag","file_id","size")}:
        raise DocumentError("OpenCloud page revision conflict")
    end=min(offset+PAGE,meta["characters"])
    next_offset=end if end<meta["characters"] else None
    text=validate_cloud_text(data.get("text"), allow_split_crlf=next_offset is not None)
    if (data.get("offset")!=offset or data.get("characters")!=meta["characters"]
            or data.get("next_offset")!=next_offset or len(text)!=end-offset):
        raise DocumentError("invalid OpenCloud page boundary")
    return {"path":path,**meta,"text":text,"offset":offset,"next_offset":next_offset}


def read_page(helper,path,offset=0,expected=None):
    meta=stat_document(helper,path)
    if (offset!=0 or expected is not None) and expected!=meta["revision"]:
        raise DocumentError("OpenCloud page revision conflict; restart at offset zero")
    page=pinned_page(helper,path,meta,offset)
    if page["text"].endswith("\r"):
        following=pinned_page(helper,path,meta,page["next_offset"])
        if not following["text"].startswith("\n"):
            raise DocumentError("unsupported control character at OpenCloud page boundary")
    return page


def read(helper,path):
    try:
        data=call(helper,path,"opencloud_read",{"path":path})
    except DocumentError:
        # Full-read helper is limited to 32 KiB. Only retry a read, never a write.
        meta=stat_document(helper,path)
        pieces=[]
        offset=0
        for _ in range(MAX_CLOUD//PAGE+1):
            page=pinned_page(helper,path,meta,offset)
            pieces.append(page["text"])
            offset=page["next_offset"]
            if offset is None:
                break
        else:
            raise DocumentError("OpenCloud page limit exceeded")
        text=validate_cloud_text("".join(pieces))
        data={"text":text,"sha256":meta["revision"],"etag":meta["etag"],"file_id":meta["file_id"],"size":meta["size"]}
    meta=metadata(data)
    text=validate_cloud_text(data.get("text"))
    raw=text.encode("utf-8")
    if len(raw)!=meta["size"] or hashlib.sha256(raw).hexdigest()!=meta["revision"]:
        raise DocumentError("OpenCloud full document integrity failure")
    return {"path":path,"text":text,**meta}


def replace(helper,path,expected,etag,file_id,old,new,apply=False):
    if not isinstance(old,str) or not old or not isinstance(new,str):
        raise DocumentError("replacement requires nonempty old and string new")
    validate_plain(old,limit=MAX_TEXT)
    validate_plain(new,limit=MAX_TEXT)
    if len(new.encode("utf-8"))>MAX_PATCH:
        raise DocumentError("OpenCloud replacement exceeds 16 KiB")
    current=read(helper,path)
    if (current["revision"],current["etag"],current["file_id"])!=(expected,etag,file_id):
        raise DocumentError("OpenCloud revision conflict")
    text=current["text"]
    changed=validate_cloud_text(replace_once(text,old,new))
    raw=changed.encode("utf-8")
    if not raw or len(raw)>MAX_CLOUD:
        raise DocumentError("OpenCloud result must contain 1 byte to 1 MiB of UTF-8 text")
    result={"path":path,"previous_revision":expected,"revision":hashlib.sha256(raw).hexdigest(),
            "dry_run":not apply,"changed":changed!=text}
    if line_endings(changed)=="mixed"!=line_endings(text):
        result["introduces_mixed_line_endings"]=True
    if apply and changed!=text:
        start=text.index(old)
        call(helper,path,"opencloud_patch_text",{"path":path,"start":str(start),"end":str(start+len(old)),
             "text":new,"etag":etag,"file_id":file_id},writable=True)
        check=read(helper,path)
        if check["file_id"]!=file_id or check["text"]!=changed:
            raise DocumentError("OpenCloud write readback mismatch; inspect remote state")
        result.update(etag=check["etag"],file_id=file_id,verified=True)
    return result


def list_directory(helper,directory):
    directory_check(directory)
    data=call(helper,directory,"opencloud_list_directory",{"directory":directory},directory=True)
    entries=data.get("entries")
    if (type(entries) is not list or len(entries)>256
            or type(data.get("depth")) is not int or data["depth"]!=1
            or type(data.get("count")) is not int or data["count"]!=len(entries)):
        raise DocumentError("invalid OpenCloud directory response")
    seen=set()
    result=[]
    for row in entries:
        if (type(row) is not dict or set(row)!={"name","type"}
                or type(row["name"]) is not str or "/" in row["name"]
                or row["type"] not in ("file","folder") or row["name"] in seen):
            raise DocumentError("invalid OpenCloud directory entry")
        directory_check(row["name"])
        if row["name"]==".":
            raise DocumentError("invalid OpenCloud directory entry")
        seen.add(row["name"])
        if row["type"]=="folder" or Path(row["name"]).suffix.lower() in (".md",".txt"):
            result.append(row)
    # Preserve the document projection without implying a complete inventory.
    # No excluded filenames or additional file-read permissions are exposed.
    return {"directory":directory,"entries":sorted(result,key=lambda r:r["name"]),
            "count":len(result),"depth":1,"grants_access":False,
            "source_count":len(entries),"excluded_file_count":len(entries)-len(result),
            "listing_scope":"document_projection","inventory_complete":False}


def create_document(helper,path,text,accept_nonatomic=False):
    path_check(path)
    text=validate_text(text)
    raw=text.encode("utf-8")
    if not 0<len(raw)<=MAX_PATCH:
        raise DocumentError("OpenCloud creation requires 1–16384 bytes")
    if accept_nonatomic is not True:
        raise DocumentError("creation requires explicit acceptance of provider non-atomic create risk")
    reply=call(helper,path,"opencloud_create",{"path":path,"text":text},writable=True,create=True)
    if reply.get("status")!="verified_created" or reply.get("atomic") is not False:
        raise DocumentError("OpenCloud creation uncertain; inspect before retry")
    expected=metadata(reply)
    check=read(helper,path)
    if (check["text"]!=text or any(check[k]!=v for k,v in expected.items())):
        raise DocumentError("OpenCloud creation readback mismatch; inspect before retry")
    return {"path":path,**expected,"verified":True,"atomic":False}
