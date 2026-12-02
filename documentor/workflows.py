"""Bounded owner-local workflows; all sources and destinations are explicit."""
import hashlib
import os
import re
from pathlib import PurePosixPath
from . import formats
from .formats import DocumentError

FIELD=re.compile(r"\{\{([A-Za-z][A-Za-z0-9_]{0,63})\}\}")
MAX_BATCH=8
MAX_BATCH_BYTES=32*1024*1024

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def custom_render(source,values):
    formats.validate_text(source)
    if len(source.encode())>65536:
        raise DocumentError("custom template exceeds 64 KiB")
    fields=set(FIELD.findall(source))
    if not fields or len(fields)>32 or type(values) is not dict or set(values)!=fields:
        raise DocumentError("custom template requires exactly its 1–32 placeholder fields")
    for value in values.values():
        formats.validate_text(value)
    # Bound expansion before constructing the result; no recursive evaluation.
    pieces=[]
    end=0
    size=0
    for match in FIELD.finditer(source):
        literal=source[end:match.start()]
        value=values[match[1]]
        size+=len(literal.encode())+len(value.encode())
        if size>formats.MAX_TEXT:
            raise DocumentError("custom template expansion exceeds limit")
        pieces.extend((literal,value))
        end=match.end()
    tail=source[end:]
    if size+len(tail.encode())>formats.MAX_TEXT:
        raise DocumentError("custom template expansion exceeds limit")
    return formats.validate_text("".join(pieces)+tail)

def custom_template(ws,path,source,expected,values):
    if PurePosixPath(path).suffix.lower()!=".md" or PurePosixPath(source).suffix.lower() not in (".md",".txt"):
        raise DocumentError("custom templates require a text source and new Markdown target")
    with ws.lock(True):
        with ws.parent(source) as (fd,name,ext):
            raw=ws.raw(fd,name)
            if sha(raw)!=expected:
                raise DocumentError("template revision conflict")
            text,_=formats.read(ext,raw)
            data=custom_render(text,values).encode()
            if sha(ws.raw(fd,name))!=expected:
                raise DocumentError("template revision conflict")
        with ws.parent(path) as (fd,name,ext):
            ws.write(fd,name,data)
            return {"path":path,"source_revision":expected,"revision":sha(data),"bytes":len(data)}

def search(ws,paths,query,limit=50):
    if type(paths) is not list or not 1<=len(paths)<=32 or any(type(p) is not str for p in paths) or len(set(paths))!=len(paths):
        raise DocumentError("search requires 1–32 distinct explicit paths")
    formats.validate_text(query)
    if not 1<=len(query)<=256 or type(limit) is not int or not 1<=limit<=100:
        raise DocumentError("search requires 1–256 characters and limit 1–100")
    matches=[]
    scanned=0
    truncated=False
    with ws.lock():
        for path in paths:
            with ws.parent(path) as (fd,name,ext):
                raw=ws.raw(fd,name)
                text,_=formats.read(ext,raw)
                revision=sha(raw)
            scanned+=1
            pos=0
            while True:
                start=text.find(query,pos)
                if start<0:
                    break
                if len(matches)==limit:
                    truncated=True
                    break
                end=start+len(query)
                matches.append({"path":path,"revision":revision,"offset":start,"end":end})
                pos=end
            if truncated:
                break
    return {"matches":matches,"scanned":scanned,"requested":len(paths),"truncated":truncated,"case_sensitive":True}

def batch_export(ws,jobs,apply=False):
    if type(apply) is not bool or type(jobs) is not list or not 1<=len(jobs)<=MAX_BATCH:
        raise DocumentError("batch requires 1–8 jobs and explicit apply boolean")
    for job in jobs:
        if (type(job) is not dict or not {"source","target","expected"}<=set(job)
                or set(job)-{"source","target","expected","rich","managed","language"}
                or any(type(job[k]) is not str for k in ("source","target","expected"))
                or any(type(job[k]) is not bool for k in ("rich","managed") if k in job)
                or ("language" in job and type(job["language"]) is not str)
                or job.get("rich") and job.get("managed")):
            raise DocumentError("invalid batch export job")
    targets=[j["target"] for j in jobs]
    if len(set(targets))!=len(targets) or set(targets)&{j["source"] for j in jobs}:
        raise DocumentError("batch targets must be distinct and not sources")
    with ws.lock(True):
        planned=[]
        total=0
        for job in jobs:
            source,target,expected=(job[k] for k in ("source","target","expected"))
            with ws.parent(source) as (fd,name,ext):
                raw=ws.raw(fd,name)
                if sha(raw)!=expected:
                    raise DocumentError("batch source revision conflict")
                text,editable=formats.read(ext,raw)
                source_ext=ext
            with ws.parent(target) as (fd,name,ext):
                try:
                    os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise DocumentError("batch target already exists")
                if ext in formats.MANAGED_ONLY and source_ext not in (".md",".txt",ext):
                    raise DocumentError("structured Office export requires JSON text source")
                if "language" in job and (ext not in (".html",".epub") or job.get("rich") or job.get("managed")):
                    raise DocumentError("language metadata supported only for HTML/EPUB")
                if job.get("rich") or job.get("managed"):
                    if not editable:
                        raise DocumentError("managed/rich export requires authoritative source")
                    if job.get("managed") and ext in formats.MANAGED_ONLY:
                        from .structured_managed import render
                    else:
                        if source_ext!=".md":
                            raise DocumentError("rich Office export requires authoritative Markdown")
                        if job.get("rich"):
                            from .office_rich import render
                        else:
                            from .office_managed import render
                    data=render(ext,text)
                else:
                    data=formats.render(ext,text,language=job.get("language"))
                total+=len(data)
                if len(data)>formats.MAX_FILE or total>MAX_BATCH_BYTES:
                    raise DocumentError("batch output exceeds limit")
            planned.append((job,data))
        result={"dry_run":not apply,"atomic_batch":False,"complete":False,
                "outputs":[{"path":j["target"],"source_revision":j["expected"],"revision":sha(data),"bytes":len(data),"status":"planned"} for j,data in planned]}
        if not apply:
            return result
        # All validation/rendering happens before any write. Each individual
        # target is create-only and atomic; no multi-file transaction is claimed.
        for i,(job,data) in enumerate(planned):
            try:
                with ws.parent(job["source"]) as (fd,name,ext):
                    if sha(ws.raw(fd,name))!=job["expected"]:
                        raise DocumentError("source changed after preflight")
                with ws.parent(job["target"]) as (fd,name,ext):
                    ws.write(fd,name,data)
                    if sha(ws.raw(fd,name))!=sha(data):
                        raise DocumentError("batch target readback failed")
                result["outputs"][i]["status"]="verified"
            except (OSError,ValueError):
                result["outputs"][i]["status"]="uncertain"
                for row in result["outputs"][i+1:]:
                    row["status"]="not_attempted"
                return result
        result["complete"]=True
        return result
