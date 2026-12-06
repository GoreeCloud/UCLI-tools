"""Local synthetic integration of exact helper source and AI admission.

No enrolled helper, real TLS origin, private files or credentials. Test
wrapper verifies the source blob every time, overrides only fictional
loopback origin and credential supplier, then calls actual helper main().
Not an installed-helper provenance or production-worker test.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import unquote

UCLI=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(UCLI))
from ucli import context_source as cs

HELPER_REF="3d4bf3dc6ef200f6fa088685d2ec059d91d6cc21"
HELPER_BLOB="5c308dfab4a274fc2e6f8e6129e3b103e034ee4f"
AI_REF="1b806f739c207ce3122e95539d17f7ca2e5ffeab"
ROOT="/dav/spaces/fixture/GoreeCloud"
DATA={name:("Synthetic "+name).encode() for name in cs.RECORDS}

def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def checkout(path,ref):
    p=Path(path)
    assert p.is_absolute()
    assert subprocess.check_output(["git","-C",str(p),"rev-parse","HEAD"],timeout=3).decode().strip()==ref
    assert not subprocess.check_output(["git","-C",str(p),"status","--porcelain","--untracked-files=all"],timeout=3)
    return p

class Handler(BaseHTTPRequestHandler):
    mode="clean"
    calls=[]
    def log_message(self,*args):pass
    def do_GET(self):
        path=unquote(self.path)
        type(self).calls.append(path)
        if path=="/graph/v1.0/me/drives":
            body=b'{"value":[{"id":"fixture","driveType":"personal"}]}'
            declared=len(body)
        else:
            assert path.startswith(ROOT+"/")
            name=path[len(ROOT)+1:]
            assert name in DATA
            body=DATA[name];declared=len(body)
            if self.mode=="drift":body+=b" changed";declared=len(body)
            elif self.mode=="oversize":body=b"x"*(cs.MAX_RECORD+1);declared=len(body)
            elif self.mode=="truncated":declared=len(body)+7
            elif self.mode=="outage":
                self.send_error(503);return
        self.send_response(200)
        self.send_header("ETag",'"fixture-revision"')
        self.send_header("OC-FileId","fixture!file")
        self.send_header("Content-Length",str(declared))
        self.end_headers()
        try:self.wfile.write(body)
        except (BrokenPipeError,ConnectionResetError):pass

def main():
    assert len(sys.argv)==3
    helper_checkout=checkout(sys.argv[1],HELPER_REF)
    ai_checkout=checkout(sys.argv[2],AI_REF)
    raw=(helper_checkout/"tools/remote-service-cli/gc-services.py").read_bytes()
    assert blob(raw)==HELPER_BLOB
    sys.path.insert(0,str(ai_checkout/"server"))
    from app import instruction_context as ai
    assert ai.RECORDS==cs.RECORDS
    server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    try:
        with tempfile.TemporaryDirectory(prefix="bounded-context-smoke-") as d:
            home=Path(d)
            source=home/"helper-source.py";source.write_bytes(raw);source.chmod(0o600)
            wrapper=home/".local/bin/gc-services";wrapper.parent.mkdir(parents=True)
            wrapper.write_text(
                "#!/usr/bin/python3\n"
                "import hashlib,types,pathlib,sys\n"
                f"raw=pathlib.Path({str(source)!r}).read_bytes()\n"
                f"assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\\0'+raw).hexdigest()=={HELPER_BLOB!r}\n"
                "m=types.ModuleType('synthetic_service_helper');m.__file__='synthetic-helper.py'\n"
                "exec(compile(raw,m.__file__,'exec'),m.__dict__)\n"
                f"m.SERVICES['opencloud']=('http://127.0.0.1:{server.server_port}',*m.SERVICES['opencloud'][1:])\n"
                "def credential(service):\n assert service=='opencloud';return {'username':'fixture','secret':'fixture'}\n"
                "m.credential=credential\n"
                "m.main()\n"
            )
            wrapper.chmod(0o700)
            manifest=home/"manifest.json"
            manifest.write_text(json.dumps({"schema_version":1,"files":{n:sha(b) for n,b in DATA.items()}}));manifest.chmod(0o600)
            config=home/"config.json"
            config.write_text(json.dumps({"schema_version":1,"dav_root":ROOT,"manifest":str(manifest),"manifest_sha256":sha(manifest.read_bytes()),"helper_sha256":sha(wrapper.read_bytes())}));config.chmod(0o600)
            pin=sha(config.read_bytes())
            def acquire():
                with patch("ucli.context_source.Path.home",return_value=home):
                    return cs.acquire_bounded_context(config,pin,approved=True)
            def clean():
                Handler.mode="clean";Handler.calls=[]
                result=acquire()
                assert tuple(result)==cs.RECORDS and dict(result)==DATA
                admitted=ai.admit_local_context(dict(result),manifest.read_bytes(),sha(manifest.read_bytes()))
                assert admitted.summary()["records_verified"]==8 and not admitted.summary()["permissions_granted"] and not admitted.summary()["provider_transmission_authorized"]
                assert Handler.calls==[path for n in cs.RECORDS for path in ("/graph/v1.0/me/drives",ROOT+"/"+n)]
            clean()
            for mode in ("drift","oversize","truncated","outage"):
                Handler.mode=mode;Handler.calls=[]
                try:acquire()
                except cs.AcquisitionRefused:pass
                else:raise AssertionError("invalid response accepted")
                assert len(Handler.calls)==2
            Handler.mode="clean";Handler.calls=[]
            with patch.object(cs,"MAX_TOTAL",sum(map(len,DATA.values()))-1):
                try:acquire()
                except cs.AcquisitionRefused:pass
                else:raise AssertionError("aggregate excess accepted")
            assert len(Handler.calls)==16
            clean()
        print("PASS exact synthetic helper -> bounded UCLI -> AI: clean, drift, oversize, truncation, outage, aggregate refusal, recovery")
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)

if __name__=="__main__":main()
