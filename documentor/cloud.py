"""Owner-local adapter to the existing gc-opencloud-mcp, not a credential client."""
import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path
from .formats import DocumentError, validate_text

MAX_CLOUD = 16384  # bounded UTF-8 bytes for the existing MCP full-read contract
STRONG_ETAG = re.compile(r'"[^"\r\n]{1,250}"')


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


def call(helper,path,name,args,writable=False):
    path_check(path)
    command=[helper_check(helper),"--allow-path",path]
    if writable:
        command.append("--allow-write")
    msgs=[
        {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"goreecloud-documentor","version":"0.3.0"}}},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":name,"arguments":args}},
    ]
    try:
        r=subprocess.run(command,input="\n".join(json.dumps(m) for m in msgs)+"\n",
                         text=True,capture_output=True,timeout=30,check=True)
        if len(r.stdout)>256*1024:
            raise ValueError("response too large")
        rows=[json.loads(line) for line in r.stdout.splitlines()]
        if len(rows)!=2 or rows[0].get("id")!=1 or rows[1].get("id")!=2:
            raise ValueError("invalid response")
        if rows[0]["result"]["serverInfo"]["name"]!="goreecloud-opencloud-owner-local":
            raise ValueError("unexpected adapter")
        result=rows[1]["result"]
        if result.get("isError"):
            raise ValueError("adapter rejected request")
        data=json.loads(result["content"][0]["text"])
        if not isinstance(data,dict):
            raise ValueError("invalid data")
        return data
    except (subprocess.SubprocessError,ValueError,KeyError,IndexError,TypeError,OSError) as exc:
        raise DocumentError("OpenCloud adapter failed or result uncertain; read back before retry") from exc


def read(helper,path):
    data=call(helper,path,"opencloud_read",{"path":path})
    try:
        text=validate_text(data["text"])
        raw=text.encode("utf-8")
        etag=data["etag"]
        identity=data["file_id"]
        revision=hashlib.sha256(raw).hexdigest()
        if (len(raw)>MAX_CLOUD or data["sha256"]!=revision
                or type(etag) is not str or not STRONG_ETAG.fullmatch(etag)
                or type(identity) is not str or not identity or len(identity)>1024
                or data["size"]!=len(raw)):
            raise ValueError("invalid remote revision")
    except (KeyError,ValueError,TypeError) as exc:
        raise DocumentError("OpenCloud text or revision metadata is unsupported") from exc
    return {"path":path,"text":text,"revision":revision,"etag":etag,"file_id":identity}


def replace(helper,path,expected,etag,file_id,old,new,apply=False):
    if not isinstance(old,str) or not old or not isinstance(new,str):
        raise DocumentError("replacement requires nonempty old and string new")
    validate_text(old)
    validate_text(new)
    current=read(helper,path)
    if (current["revision"],current["etag"],current["file_id"])!=(expected,etag,file_id):
        raise DocumentError("OpenCloud revision conflict")
    text=current["text"]
    if text.count(old)!=1:
        raise DocumentError("old text must occur exactly once")
    changed=validate_text(text.replace(old,new,1))
    raw=changed.encode("utf-8")
    if len(raw)>MAX_CLOUD:
        raise DocumentError("OpenCloud bridge text exceeds limit")
    result={"path":path,"previous_revision":expected,"revision":hashlib.sha256(raw).hexdigest(),
            "dry_run":not apply,"changed":changed!=text}
    if apply and changed!=text:
        start=text.index(old)
        call(helper,path,"opencloud_patch_text",{"path":path,"start":str(start),"end":str(start+len(old)),
             "text":new,"etag":etag,"file_id":file_id},writable=True)
        check=read(helper,path)
        if check["file_id"]!=file_id or check["text"]!=changed:
            raise DocumentError("OpenCloud write readback mismatch; inspect remote state")
        result.update(etag=check["etag"],file_id=file_id,verified=True)
    return result
