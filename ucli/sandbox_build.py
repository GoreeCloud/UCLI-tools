"""Fixed offline builder for small dependency-free flat Python modules."""
WHEEL_BUILD = r"""import base64,csv,hashlib,io,json,re,sys,zipfile
from pathlib import Path

def require(ok):
    if not ok:
        raise ValueError('unsupported build input')

def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d)
        d[k]=v
    return d

def build():
    root=Path('/workspace')
    manifest=root/'wheel.json'
    require(manifest.is_file() and manifest.stat().st_size<=1024)
    spec=json.loads(manifest.read_bytes(),object_pairs_hook=unique)
    require(isinstance(spec,dict) and set(spec)=={'name','version'})
    name,version=spec['name'],spec['version']
    require(isinstance(name,str) and re.fullmatch(r'[a-z][a-z0-9_]{0,47}',name))
    require(isinstance(version,str) and re.fullmatch(r'(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})',version))
    require(sys.argv[1]==name+'-'+version+'-py3-none-any.whl')
    entries=sorted(p for p in root.iterdir() if p!=manifest)
    require(1<=len(entries)<=32)
    members={}
    total=0
    for p in entries:
        require(p.is_file() and re.fullmatch(r'[a-z][a-z0-9_]{0,63}\.py',p.name))
        require(p.name not in ('setup.py','conftest.py'))
        data=p.read_bytes()
        total+=len(data)
        require(total<=48*1024)
        compile(data,p.name,'exec',dont_inherit=True)
        members[p.name]=data
    require(name+'.py' in members)
    prefix=name+'-'+version+'.dist-info/'
    members[prefix+'METADATA']=('Metadata-Version: 2.1\nName: '+name+'\nVersion: '+version+'\n\n').encode()
    members[prefix+'WHEEL']=b'Wheel-Version: 1.0\nGenerator: ucli-sandbox-wheel-build-v1\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n'
    record=prefix+'RECORD'
    rows=io.StringIO(newline='')
    writer=csv.writer(rows,lineterminator='\n')
    for n,data in sorted(members.items()):
        digest=base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
        writer.writerow((n,'sha256='+digest,str(len(data))))
    writer.writerow((record,'',''))
    members[record]=rows.getvalue().encode()
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_STORED) as archive:
        for n in sorted(members,key=lambda n:(n.startswith(prefix),n==record,n)):
            info=zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=0o100644<<16
            archive.writestr(info,members[n])
    data=out.getvalue()
    require(0<len(data)<65536)
    sys.stdout.buffer.write(data)
try:
    build()
except Exception:
    sys.exit('wheel build rejected: unsupported fixture or syntax')
"""
