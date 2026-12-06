"""Fixed, deliberately narrow wheel inspection payload; never installs a wheel."""
WHEEL_CHECK = r"""import base64,csv,hashlib,io,re,stat,sys,zipfile
from email.parser import BytesParser
from email.policy import default
from pathlib import Path

def require(condition):
    if not condition:
        raise ValueError('wheel policy or integrity mismatch')

def inspect():
    root = Path('/workspace')
    wheels = list(root.glob('*.whl'))
    require(len(wheels)==1 and len(list(root.iterdir()))==1)
    wheel = wheels[0]
    match = re.fullmatch(r'([A-Za-z0-9_]+)-([0-9][A-Za-z0-9_.+]*)-py3-none-any\.whl',wheel.name)
    require(match is not None)
    name,version = match.groups()
    prefix = name+'-'+version+'.dist-info/'
    record = prefix+'RECORD'
    with zipfile.ZipFile(wheel) as archive:
        infos = archive.infolist()
        require(3 <= len(infos) <= 256)
        names,folded = set(),set()
        total = 0
        for item in infos:
            n = item.filename
            parts = n.split('/')
            require(item.orig_filename == n and 0 < len(n) <= 512 and len(parts)<=9)
            require(all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}',p) and not p.endswith('.') for p in parts))
            require(n not in names and n.casefold() not in folded)
            require(not any(p.lower().endswith(('.data','.pth','.so','.dll','.dylib','.pyd','.exe','.pyc')) for p in parts))
            require(not any(p.lower().endswith('.dist-info') for p in parts) or n.startswith(prefix))
            require(not item.is_dir() and not item.flag_bits & 1 and item.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED))
            require(stat.S_IFMT(item.external_attr >> 16) in (0,stat.S_IFREG) and not (item.external_attr >> 16) & 0o7000)
            total += item.file_size
            require(item.file_size <= 1024*1024 and total <= 8*1024*1024)
            names.add(n);folded.add(n.casefold())
        require(all('/'.join(n.split('/')[:i]).casefold() not in folded for n in names for i in range(1,len(n.split('/')))))
        require({record,prefix+'WHEEL',prefix+'METADATA'} <= names)
        require(not {prefix+'RECORD.jws',prefix+'RECORD.p7s'} & names)
        def read(n):
            with archive.open(n) as f:
                data = f.read(1024*1024+1)
            require(len(data)==archive.getinfo(n).file_size)
            return data
        rows = list(csv.reader(io.StringIO(read(record).decode('utf-8'),newline=''),strict=True))
        require(len(rows)==len(names))
        seen = set()
        for row in rows:
            require(len(row)==3)
            n,digest,size = row
            require(n in names and n not in seen)
            seen.add(n)
            if n==record:
                require(digest=='' and size=='')
            else:
                data = read(n)
                expected = 'sha256='+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip('=')
                require(digest==expected and size==str(len(data)))
        require(seen==names)
        def headers(n):
            msg=BytesParser(policy=default).parsebytes(read(n))
            require(not msg.defects)
            return msg
        w=headers(prefix+'WHEEL')
        m=headers(prefix+'METADATA')
        require(w.get_all('Wheel-Version')==['1.0'] and w.get_all('Root-Is-Purelib')==['true'] and w.get_all('Tag')==['py3-none-any'])
        require(len(m.get_all('Name',[]))==1 and m.get_all('Version')==[version])
        require(re.sub(r'[-_.]+','_',str(m['Name'])).lower()==name.lower())
        require(len(m.get_all('Metadata-Version',[]))==1)
        print('Wheel integrity checked: %d members, %d expanded bytes' % (len(names),total))
try:
    inspect()
except Exception:
    sys.exit('wheel inspection rejected: unsupported format or integrity mismatch')
"""
