import base64, hashlib, json, os, secrets, ssl, time, urllib.error, urllib.request
from urllib.parse import quote, urlencode, urlsplit, unquote
from xml.etree import ElementTree as ET

with open("/proc/net/dev", encoding="ascii") as interfaces:
    assert [line.split(":", 1)[0].strip() for line in list(interfaces)[2:]] == ["lo"]
assert os.readlink("/proc/self/ns/net") != os.environ["PARENT_NETNS"]
with open(f"/proc/{int(os.environ['LAB_SERVER_PID'])}/cmdline", "rb") as proc:
    assert proc.read().split(b"\0")[:2] == [os.fsencode(os.path.join(os.environ["HOME"],"opencloud")), b"server"]
origin="https://localhost:19200"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
passwords={"admin":os.environ["LAB_PASSWORD"]}
user_ids={}

def call(user, method, path, body=None, headers=None):
    p=urlsplit(path)
    assert p.path.startswith("/") and not p.netloc and not p.scheme and not p.fragment
    auth=base64.b64encode((user+":"+passwords[user]).encode()).decode()
    req=urllib.request.Request(origin+path,data=body,method=method,
                               headers={"Authorization":"Basic "+auth,**(headers or {})})
    try:
        with opener.open(req,timeout=5) as r: return r.status,r.headers,r.read(100000)
    except urllib.error.HTTPError as e:
        return e.code,e.headers,e.read(100000)

def jcall(user,method,path,data=None):
    return call(user,method,path,json.dumps(data).encode() if data is not None else None,
                {"Content-Type":"application/json","Accept":"application/json"})

for _ in range(45):
    try:
        status,_,_=jcall("admin","GET","/graph/v1.0/me/drives")
        if status==200: break
    except OSError: pass
    time.sleep(1)
else: raise SystemExit("Disposable OpenCloud did not become ready.")


import subprocess
import sys
from pathlib import Path

publisher="qualificationpublisher"
pw=secrets.token_urlsafe(24)
status,_,res=jcall("admin","POST","/graph/v1.0/users",{
    "onPremisesSamAccountName":publisher,"displayName":publisher,"mail":publisher+"@example.invalid",
    "accountEnabled":True,"passwordProfile":{"password":pw},
})
assert status==201,("create synthetic publisher",status)
publisher_id=json.loads(res)["id"]
passwords[publisher]=pw
if sys.argv[1:] == ["native-roles"]:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from native_app_password import parse_created_app_password
    with_password=subprocess.run([os.path.join(os.environ["HOME"],"opencloud"),"auth-app","create",
        "--user-name",publisher,"--expiration","2m"],stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=25,check=False)
    assert with_password.returncode==0, "isolated native app password was not issued"
    password=parse_created_app_password(with_password.stdout,publisher)
    assert password.count(b" ") == 5, "isolated default generator did not produce six words"
    passwords[publisher]=password.decode("ascii")
    del with_password, password
    status,_,res=jcall(publisher,"GET","/graph/v1.0/me")
    assert status==200 and json.loads(res)["id"]==publisher_id, "native credential identity not verified"
    print("Native app password: six words preserved and exact disposable publisher identity verified.",flush=True)
status,_,res=jcall("admin","GET","/graph/v1.0/me")
assert status==200
owner_id=json.loads(res)["id"]
name="GoreeCloud AI APK Qualification"
status,_,res=jcall("admin","POST","/graph/v1.0/drives",{
    "name":name,"driveType":"project","quota":{"total":10485760}})
assert status==201,("create synthetic project",status)
space=json.loads(res)["id"]
q=quote(space,safe="")

def auth_fd(user):
    rd,wr=os.pipe()
    try:
        with os.fdopen(wr,"wb") as stream:
            stream.write(("Basic "+base64.b64encode((user+":"+passwords[user]).encode()).decode()+"\n").encode())
    except BaseException:
        os.close(rd)
        raise
    return rd

def run_role(checked_owner):
    fds=(auth_fd("admin"),auth_fd(publisher))
    try:
        return subprocess.run([sys.executable,"-E","-s",str(Path(__file__).with_name("project_role_cli.py")),
            "--lab-apply","--project-id",space,"--owner-id",checked_owner,"--publisher-id",publisher_id,
            "--owner-auth-fd",str(fds[0]),"--publisher-auth-fd",str(fds[1])],
            pass_fds=fds,capture_output=True,text=True,timeout=50)
    finally:
        for fd in fds:
            os.close(fd)

denied=run_role(publisher_id)
assert denied.returncode==1 and ("distinct verified" in denied.stderr),denied.stderr
done=run_role(owner_id)
assert done.returncode==0,done.stderr
assert json.loads(done.stdout)["status"]=="isolated-role-handoff-verified"
once_more=run_role(owner_id)
assert once_more.returncode==1 and "unexpected role state" in once_more.stderr,once_more.stderr
print("Role handoff: distinct credentials verified; publisher became sole manager, original account became viewer; repeat refused.",flush=True)

fd=auth_fd(publisher)
try:
    written=subprocess.run([sys.executable,"-I",str(Path(__file__).with_name("project_fixture_cli.py")),
        "--lab","--apply","--project-id",space,"--publisher-id",publisher_id,"--viewer-id",owner_id,
        "--auth-fd",str(fd)],pass_fds=(fd,),capture_output=True,text=True,timeout=40)
finally:
    os.close(fd)
assert written.returncode==0,written.stderr
item=json.loads(written.stdout)["fixture"]
path="/dav/spaces/"+q+"/"+item
code,_,bytes_=call("admin","GET",path)
assert code==200 and json.loads(bytes_)=={"format":"goreecloud-opencloud-qualification","synthetic":True}
assert call("admin","PUT",path,b"viewer should not write")[0] in (403,404)
print("Role handoff verified by real CLI upload and original user's read-only access.",flush=True)
