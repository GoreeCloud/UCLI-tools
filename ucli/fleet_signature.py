"""Development fleet detached signature verifier prototype.
Read-only; trusted quiescent local files. Never grants deployment authority.
"""
import hashlib,os,re,stat,subprocess,tempfile
from pathlib import Path
PURPOSE="goreecloud-ucli-fleet-development-v1"
def bounded(path,limit):
    p=Path(path)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.getuid() or s.st_mode&0o077 or not 0<s.st_size<=limit:
            raise ValueError("unsafe input")
        data=f.read(limit+1)
        t=os.fstat(f.fileno())
        if len(data)!=s.st_size or (s.st_size,s.st_mtime_ns,s.st_ctime_ns)!=(t.st_size,t.st_mtime_ns,t.st_ctime_ns):
            raise ValueError("input changed")
        return data
def verify(manifest,signature,trust,principal,manifest_pin,trust_pin):
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,128}",principal):
        raise ValueError("invalid principal")
    for pin in (manifest_pin,trust_pin):
        if not re.fullmatch(r"[0-9a-f]{64}",pin):
            raise ValueError("invalid digest")
    raw=bounded(manifest,4194304)
    sig=bounded(signature,16384)
    allowed=bounded(trust,65536)
    if hashlib.sha256(raw).hexdigest()!=manifest_pin or hashlib.sha256(allowed).hexdigest()!=trust_pin:
        raise ValueError("independent digest mismatch")
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        for name,data in (("signature",sig),("trust",allowed)):
            fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"wb") as f:f.write(data)
        try:
            result=subprocess.run(["/usr/bin/ssh-keygen","-Y","verify","-f",str(root/"trust"),"-I",principal,"-n",PURPOSE,"-s",str(root/"signature")],input=raw,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10,env={"PATH":"/usr/bin:/bin","HOME":tmp,"LC_ALL":"C.UTF-8"})
        except subprocess.TimeoutExpired:
            raise ValueError("signature verification timed out") from None
    if result.returncode!=0:raise ValueError("signature not trusted")
    return {"signature_verified":True,"manifest_sha256":manifest_pin,"trust_sha256":trust_pin,"purpose":PURPOSE,"activation_authorized":False}
