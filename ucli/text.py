"""Local text and JSON tools; no evaluation."""
import json
from .files import regular, open_regular

MAX = 4*1024*1024

def read(path):
    p,s=regular(path)
    if s.st_size>MAX:
        raise ValueError("text exceeds 4 MiB limit")
    with open_regular(p,s) as f:
        b=f.read(MAX+1)
    if len(b)>MAX:
        raise ValueError("text exceeds 4 MiB limit")
    return b.decode("utf-8")

def count(path):
    s=read(path)
    return {"lines":len(s.splitlines()),"words":len(s.split()),"characters":len(s)}

def json_check(path):
    obj=json.loads(read(path),parse_constant=lambda x: (_ for _ in ()).throw(ValueError("non-standard JSON constant")))
    return {"valid":True,"type":type(obj).__name__}

def json_format(path):
    obj=json.loads(read(path),parse_constant=lambda x: (_ for _ in ()).throw(ValueError("non-standard JSON constant")))
    return obj
