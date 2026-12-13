"""Reconciled fixed developer profiles from the earlier sandbox draft.

No recursive workspace copying, arbitrary command dispatch or source execution.
"""
import base64
import json
import os
import re
import subprocess
import sys
import tempfile

from . import sandbox_lab as lab, resource_guard as guard, sandbox_workspace as workspace

UNIT = re.compile(r"ucli-resource-[0-9a-f]{32}\.service\Z")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}\.py\Z")
STATES = {"active":"active","activating":"transitioning","deactivating":"transitioning",
          "reloading":"transitioning","refreshing":"transitioning","maintenance":"transitioning",
          "inactive":"inactive","failed":"failed"}
MAX_UNITS = 128
MAX_REPORT = 65536
MAX_FILES = 8
MAX_BYTES = 256*1024

WORKER = """import base64,json,sys
files=json.load(sys.stdin)
count=0
for item in files:
    try:
        compile(base64.b64decode(item,validate=True),'reviewed.py','exec',dont_inherit=True)
    except (SyntaxError,ValueError,UnicodeError):
        break
    count+=1
print(json.dumps({'compiled':count},separators=(',',':')))
"""


def _summarize(raw):
    rows=json.loads(raw,object_pairs_hook=lab._unique_pairs)
    if not isinstance(rows,list) or len(rows)>MAX_UNITS:
        raise ValueError("invalid lifecycle inventory")
    counts=dict.fromkeys(("active","transitioning","inactive","failed"),0)
    seen=set()
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError("invalid lifecycle row")
        unit,active=row.get("unit"),row.get("active")
        if (not isinstance(unit,str) or not UNIT.fullmatch(unit) or unit in seen
                or row.get("load")!="loaded" or not isinstance(active,str) or active not in STATES):
            raise ValueError("invalid lifecycle row")
        seen.add(unit)
        counts[STATES[active]]+=1
    return counts


def monitor():
    kind="sandbox-lifecycle-observation"
    fields={"automatic_repair":False,"host_wide_health_verified":False}
    try:
        env=guard._environment()
        with tempfile.TemporaryFile() as out:
            result=subprocess.run([str(guard.CTL),"--user","list-units","ucli-resource-*.service",
                                   "--all","--type=service","--no-pager","--output=json"],
                                  env=env,cwd="/",stdin=subprocess.DEVNULL,stdout=out,
                                  stderr=subprocess.DEVNULL,timeout=3,check=False,
                                  preexec_fn=lab._limits)
            out.seek(0)
            raw=out.read(MAX_REPORT+1)
        if result.returncode or len(raw)>MAX_REPORT:
            raise ValueError("lifecycle readback refused")
        counts=_summarize(raw)
        return lab.receipt(kind,"complete" if not counts["failed"] else "failed-units-observed",
                           observed=True,counts=counts,idle=sum(counts.values())==0,**fields)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return lab.receipt(kind,"unavailable-or-refused",observed=False,**fields)


def _load(root,manifest,pin):
    if sys.platform!="linux" or os.getuid()==0:
        raise ValueError("non-root Linux required")
    directory,before=workspace._root(root)
    model=json.loads(lab._private_bytes(manifest,pin),object_pairs_hook=lab._unique_pairs)
    if (not isinstance(model,dict) or set(model)!={"schema_version","files"}
            or type(model["schema_version"]) is not int or model["schema_version"]!=1
            or not isinstance(model["files"],list) or not 1<=len(model["files"])<=MAX_FILES):
        raise ValueError("invalid source manifest")
    names=set()
    files=[]
    total=0
    for item in model["files"]:
        if (not isinstance(item,dict) or set(item)!={"name","sha256"}
                or not isinstance(item["name"],str) or not NAME.fullmatch(item["name"])
                or item["name"] in names or not workspace._pin(item["sha256"])):
            raise ValueError("invalid source entry")
        names.add(item["name"])
        data=lab._private_bytes(directory/item["name"],item["sha256"])
        total+=len(data)
        if total>MAX_BYTES:
            raise ValueError("source budget")
        files.append(base64.b64encode(data).decode("ascii"))
    if lab._identity(directory.lstat())!=lab._identity(before) or directory.resolve(strict=True)!=directory:
        raise ValueError("source directory changed")
    return files,total


def python_check(root,manifest,manifest_sha256):
    kind="sandbox-guarded-python-syntax"
    fields={"source_executed":False,"source_imported":False,"bytecode_exported":False}
    try:
        files,total=_load(root,manifest,manifest_sha256)
        args=lab._base()+["--remount-ro","/","--","/usr/bin/python3","-I","-B","-c",WORKER]
        status,raw=guard._run_isolated(args,json.dumps(files,separators=(",",":")).encode("ascii"),timeout=30)
        if status!="complete":
            return guard._receipt(kind,status,**fields)
        model=json.loads(raw,object_pairs_hook=lab._unique_pairs)
        if (not isinstance(model,dict) or set(model)!={"compiled"} or type(model["compiled"]) is not int
                or not 0<=model["compiled"]<=len(files)):
            raise ValueError("invalid syntax result")
        if model["compiled"]!=len(files):
            return guard._receipt(kind,"syntax-rejected",files_compiled=model["compiled"],
                                  failed_file_index=model["compiled"]+1,**fields)
        return guard._receipt(kind,"complete",manifest_sha256=manifest_sha256,
                              files_compiled=len(files),input_bytes=total,**fields)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return guard._receipt(kind,"unavailable-or-refused",**fields)
