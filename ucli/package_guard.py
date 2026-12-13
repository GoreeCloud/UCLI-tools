"""PackageGuard: fixed offline flat pure-Python wheel development profile.

A deliberately narrow subset of the PyPA wheel format, not a general verifier,
installer, vulnerability scanner, signature service or publishing tool.
"""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from . import sandbox_lab as lab, resource_guard as guard, sandbox_workspace as workspace
from . import browser_guard as publication

NAME = re.compile(r"[a-z][a-z0-9_]{0,47}\Z")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\Z")
SOURCE = re.compile(r"[a-z][a-z0-9_]{0,47}\.py\Z")
WHEEL = re.compile(r"([a-z][a-z0-9_]{0,47})-((?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5}))-py3-none-any\.whl\Z")
MAX_SOURCE = 48*1024
MAX_FILES = 8
MAX_WHEEL = 64*1024

# Fixed worker. Never imports reviewed modules, invokes a build hook, extracts
# an archive or installs dependencies. The check profile intentionally accepts
# only this flat, dependency-free subset, including stored/deflated members.
WORKER = r"""import base64,csv,hashlib,io,json,re,stat,sys,zipfile
from email.parser import BytesParser
from email.policy import default

def require(ok):
    if not ok:
        raise ValueError('profile refused')

def digest(data):
    return 'sha256='+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode('ascii').rstrip('=')

def source_name(name):
    return re.fullmatch(r'[a-z][a-z0-9_]{0,47}\.py',name) and name not in ('setup.py','conftest.py')

def inspect(raw,name,version):
    require(0<len(raw)<65536)
    prefix=name+'-'+version+'.dist-info/'
    record=prefix+'RECORD'
    required={record,prefix+'METADATA',prefix+'WHEEL'}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        require(4<=len(infos)<=11)
        members={}
        total=0
        for item in infos:
            n=item.filename
            require(n==item.orig_filename and n not in members)
            require(n in required or source_name(n))
            require(not item.is_dir() and not item.flag_bits&1 and item.compress_type in (0,8))
            require(stat.S_IFMT(item.external_attr>>16) in (0,stat.S_IFREG) and not (item.external_attr>>16)&0o7000)
            require(0<=item.file_size<=49152)
            total+=item.file_size
            require(total<=65536)
            with z.open(item) as f:
                data=f.read(49153)
            require(len(data)==item.file_size)
            members[n]=data
    require(required<=members.keys() and name+'.py' in members)
    sources={n:data for n,data in members.items() if n not in required}
    require(1<=len(sources)<=8 and sum(map(len,sources.values()))<=49152)
    rows=list(csv.reader(io.StringIO(members[record].decode('utf-8'),newline=''),strict=True))
    require(len(rows)==len(members))
    seen=set()
    for row in rows:
        require(len(row)==3)
        n,hash_value,size=row
        require(n in members and n not in seen)
        seen.add(n)
        if n==record:
            require(hash_value==size=='')
        else:
            require(hash_value==digest(members[n]) and size==str(len(members[n])))
    require(seen==members.keys())
    def headers(n,keys):
        m=BytesParser(policy=default).parsebytes(members[n])
        require(not m.defects and not m.is_multipart() and not m.get_payload())
        require(set(m.keys())==keys and len(m.keys())==len(keys))
        return m
    w=headers(prefix+'WHEEL',{'Wheel-Version','Generator','Root-Is-Purelib','Tag'})
    m=headers(prefix+'METADATA',{'Metadata-Version','Name','Version'})
    require(w['Wheel-Version']=='1.0' and w['Root-Is-Purelib']=='true' and w['Tag']=='py3-none-any')
    require(m['Metadata-Version']=='2.1' and m['Name']==name and m['Version']==version)
    return {'members':len(members),'source_files':len(sources),'expanded_bytes':total}

def build(job):
    name,version=job['name'],job['version']
    members={}
    for n,encoded in job['files'].items():
        require(source_name(n))
        data=base64.b64decode(encoded,validate=True)
        compile(data,n,'exec',dont_inherit=True)
        members[n]=data
    require(name+'.py' in members and 1<=len(members)<=8 and sum(map(len,members.values()))<=49152)
    prefix=name+'-'+version+'.dist-info/'
    members[prefix+'METADATA']=('Metadata-Version: 2.1\nName: '+name+'\nVersion: '+version+'\n\n').encode('ascii')
    members[prefix+'WHEEL']=b'Wheel-Version: 1.0\nGenerator: ucli-packageguard-v1\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n'
    record=prefix+'RECORD'
    rows=io.StringIO(newline='')
    writer=csv.writer(rows,lineterminator='\n')
    for n,data in sorted(members.items()):
        writer.writerow((n,digest(data),len(data)))
    writer.writerow((record,'',''))
    members[record]=rows.getvalue().encode('ascii')
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as z:
        for n in sorted(members,key=lambda n:(n.startswith(prefix),n==record,n)):
            entry=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0))
            entry.create_system=3
            entry.external_attr=0o100644<<16
            z.writestr(entry,members[n])
    raw=out.getvalue()
    inspect(raw,name,version)
    sys.stdout.buffer.write(raw)

try:
    job=json.load(sys.stdin)
    if job['operation']=='build':
        build(job)
    elif job['operation']=='check':
        raw=base64.b64decode(job['wheel'],validate=True)
        print(json.dumps(inspect(raw,job['name'],job['version']),separators=(',',':')))
    else:
        raise ValueError()
except Exception:
    sys.exit(74)
"""


def _linux():
    if sys.platform!="linux" or os.getuid()==0:
        raise ValueError("non-root Linux required")


def _load(root,manifest,pin):
    _linux()
    directory,before=workspace._root(root)
    model=json.loads(lab._private_bytes(manifest,pin),object_pairs_hook=lab._unique_pairs)
    if (not isinstance(model,dict) or set(model)!={"schema_version","name","version","files"}
            or type(model["schema_version"]) is not int or model["schema_version"]!=1
            or not isinstance(model["name"],str) or not NAME.fullmatch(model["name"])
            or not isinstance(model["version"],str) or not VERSION.fullmatch(model["version"])
            or not isinstance(model["files"],list) or not 1<=len(model["files"])<=MAX_FILES):
        raise ValueError("invalid package manifest")
    files={}
    total=0
    for row in model["files"]:
        if (not isinstance(row,dict) or set(row)!={"name","sha256"}
                or not isinstance(row["name"],str) or not SOURCE.fullmatch(row["name"])
                or row["name"] in ("setup.py","conftest.py") or row["name"] in files
                or not workspace._pin(row["sha256"])):
            raise ValueError("invalid source")
        data=lab._private_bytes(directory/row["name"],row["sha256"])
        total+=len(data)
        if total>MAX_SOURCE:
            raise ValueError("source budget")
        files[row["name"]]=base64.b64encode(data).decode("ascii")
    if model["name"]+".py" not in files:
        raise ValueError("missing module")
    if lab._identity(directory.lstat())!=lab._identity(before) or directory.resolve(strict=True)!=directory:
        raise ValueError("input directory changed")
    return {"operation":"build","name":model["name"],"version":model["version"],"files":files},directory


def _execute(job):
    args=lab._base()+["--remount-ro","/","--","/usr/bin/python3","-I","-B","-S","-c",WORKER]
    return guard._run_isolated(args,json.dumps(job,ensure_ascii=True,separators=(",",":")).encode("ascii"),timeout=30)


def _receipt(kind,status,**fields):
    return guard._receipt(kind,status,installed=False,source_executed=False,
                          signature_verified=False,dependency_safety_verified=False,**fields)


def _check(raw,name,version):
    if not 0<len(raw)<MAX_WHEEL:
        raise ValueError("wheel budget")
    status,data=_execute({"operation":"check","name":name,"version":version,
                          "wheel":base64.b64encode(raw).decode("ascii")})
    if status!="complete":
        return status,{}
    model=json.loads(data,object_pairs_hook=lab._unique_pairs)
    if (not isinstance(model,dict) or set(model)!={"members","source_files","expanded_bytes"}
            or any(type(v) is not int for v in model.values()) or not 1<=model["source_files"]<=MAX_FILES
            or model["members"]!=model["source_files"]+3 or not 0<model["expanded_bytes"]<=MAX_WHEEL):
        raise ValueError("invalid wheel evidence")
    return status,model


def check(path,expected_sha256):
    kind="sandbox-package-wheel-check"
    try:
        _linux()
        match=WHEEL.fullmatch(Path(path).name)
        if not match:
            raise ValueError("unsupported wheel filename")
        raw=lab._private_bytes(path,expected_sha256,binary=True)
        status,metadata=_check(raw,*match.groups())
        return _receipt(kind,status,**(dict(metadata,wheel_sha256=expected_sha256,wheel_bytes=len(raw)) if status=="complete" else {}))
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused")


def _build(job):
    status,raw=_execute(job)
    if status!="complete":
        return status,b"",{}
    status,metadata=_check(raw,job["name"],job["version"])
    return status,raw if status=="complete" else b"",metadata


def build(root,manifest,manifest_sha256):
    kind="sandbox-package-wheel-build"
    try:
        job,_=_load(root,manifest,manifest_sha256)
        status,raw,metadata=_build(job)
        if status!="complete":
            return _receipt(kind,status)
        return _receipt(kind,status,manifest_sha256=manifest_sha256,wheel_sha256=hashlib.sha256(raw).hexdigest(),
                        wheel_bytes=len(raw),published=False,**metadata)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused")


def export(root,manifest,manifest_sha256,wheel_sha256,output):
    kind="sandbox-package-wheel-export"
    fd=None
    try:
        job,directory=_load(root,manifest,manifest_sha256)
        if not workspace._pin(wheel_sha256):
            raise ValueError("independent result digest required")
        path=Path(output)
        if path.name!=job["name"]+"-"+job["version"]+"-py3-none-any.whl":
            raise ValueError("wrong wheel destination filename")
        if path.parent==directory or directory in path.parent.parents:
            raise ValueError("destination must be outside input tree")
        fd,name=publication._destination(output,"whl")
        if os.path.samestat(os.fstat(fd),directory.lstat()):
            raise ValueError("destination aliases input root")
        status,raw,metadata=_build(job)
        if status!="complete":
            return _receipt(kind,status)
        if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),wheel_sha256):
            return _receipt(kind,"result-mismatch")
        status=publication._publish(fd,name,raw,parent=path.parent)
        if status!="complete":
            return _receipt(kind,status)
        return _receipt(kind,status,manifest_sha256=manifest_sha256,wheel_sha256=wheel_sha256,
                        wheel_bytes=len(raw),published=True,**metadata)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused")
    finally:
        if fd is not None:
            os.close(fd)
