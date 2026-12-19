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

for user in ("rotationpublisher","rotationreader","rotationoutsider"):
    pw=secrets.token_urlsafe(24)
    status,_,res=jcall("admin","POST","/graph/v1.0/users",{
        "onPremisesSamAccountName":user,"displayName":user,"mail":user+"@example.invalid",
        "accountEnabled":True,"passwordProfile":{"password":pw},
    })
    assert status==201,("fixture user creation",user,status)
    passwords[user]=pw
    user_ids[user]=json.loads(res)["id"]

status,_,res=jcall("admin","POST","/graph/v1.0/drives",{
    "name":"Disposable Release Rotation","driveType":"project","quota":{"total":10485760}})
assert status==201,("fixture project creation",status)
space=json.loads(res)["id"]
share="/ocs/v2.php/apps/files_sharing/api/v1/shares"
for user,role in (("rotationpublisher","manager"),("rotationreader","viewer")):
    data=urlencode({"space_ref":space,"shareType":"7","shareWith":user,"role":role}).encode()
    status,_,res=call("admin","POST",share+"?format=json",data,
        {"Content-Type":"application/x-www-form-urlencoded","OCS-APIRequest":"true","Accept":"application/json"})
    assert status==200,("fixture membership create",user,status)
    reply=json.loads(res)
    assert str(reply["ocs"]["meta"]["statuscode"])=="200",("fixture membership response",user,reply["ocs"]["meta"]["statuscode"])
q=quote(space,safe="")
base="/dav/spaces/"+q+"/"
publisher="rotationpublisher"
reader="rotationreader"
outsider="rotationoutsider"
status,_,res=call(publisher,"DELETE",share+"/"+q+"?shareWith=admin&format=json",
                  headers={"OCS-APIRequest":"true","Accept":"application/json"})
assert status==200 and str(json.loads(res)["ocs"]["meta"]["statuscode"])=="200",("remove bootstrap membership",status)
print("Dedicated project and three synthetic identities created; bootstrap account removed as member.",flush=True)
for _ in range(20):
    status,_,_=call(publisher,"PROPFIND",base,headers={"Depth":"0"})
    if status==207: break
    time.sleep(1)
else: raise AssertionError(("publisher project membership",status))
assert call(publisher,"MKCOL",base+"active")[0]==201
original={n:(f"synthetic APK build {n}\r\n").encode()+bytes([0,n]) for n in (3,4,5,6)}
def artifact(folder,n): return base+folder+f"/build{n}.apk"
def put(user,path,bytes_): return call(user,"PUT",path,bytes_,{"Content-Type":"application/octet-stream"})[0]
def assert_body(user,path,expected):
    s,_,b=call(user,"GET",path)
    assert s==200 and b==expected,("exact readback",user,s)
for n in (3,4,5): assert put(publisher,artifact("active",n),original[n])==201
assert_body(reader,artifact("active",3),original[3])
for method,path,data,headers in (
    ("PUT",artifact("active",3),b"viewer overwrite",{}),
    ("PUT",artifact("active",6),b"viewer create",{}),
    ("DELETE",artifact("active",3),None,{}),
    ("MOVE",artifact("active",3),None,{"Overwrite":"F","Destination":origin+artifact("active",6)}),
):
    status=call(reader,method,path,data,headers)[0]
    assert status in (403,404),("Viewer mutation not refused",method,status)
    assert_body(reader,artifact("active",3),original[3])
assert call(outsider,"GET",artifact("active",3))[0] in (403,404)
assert put(outsider,artifact("active",6),b"outsider bytes") in (403,404)
assert call("admin","GET",artifact("active",3))[0] in (403,404)
assert put("admin",artifact("active",6),b"bootstrap account bytes") in (403,404)
expected_roles={
    user_ids[publisher]:["312c0871-5ef7-4b3a-85b6-0e4074c64049"],
    user_ids[reader]:["a8d5fe5e-96e3-418d-825b-534dbdf22b99"],
}
def verify_membership():
    status,_,res=jcall(publisher,"GET","/graph/v1beta1/drives/"+q+"/root/permissions")
    assert status==200,("root membership readback",status)
    permissions=json.loads(res)
    assert not permissions.get("@odata.nextLink"),"incomplete membership readback"
    actual_roles={}
    for member in permissions["value"]:
        grantees=member.get("grantedToIdentitiesV2") or member.get("grantedToIdentities") or (
            [member.get("grantedToV2") or member.get("grantedTo")] if member.get("grantedToV2") or member.get("grantedTo") else [])
        assert len(grantees)==1 and set(grantees[0])=={"user"},("unexpected permission shape",tuple(member))
        who=grantees[0]["user"]["id"]
        assert who not in actual_roles
        actual_roles[who]=member["roles"]
    assert actual_roles==expected_roles,("unexpected project membership",sorted(actual_roles.values()))
verify_membership()
print("One publisher and one viewer confirmed by complete membership readback; nonmember and removed bootstrap denied.",flush=True)
print("Viewer reads exact bytes but cannot overwrite, create, delete or move.",flush=True)

def inventory(user):
    status,_,body=call(user,"PROPFIND",base+"active/",headers={"Depth":"1"})
    assert status==207,("independent active inventory",status)
    names=set()
    for row in ET.fromstring(body).findall("{DAV:}response"):
        path=unquote(urlsplit(row.findtext("{DAV:}href") or "").path).rstrip("/")
        leaf=path.rsplit("/",1)[-1]
        scope=f"/dav/spaces/{space}/active"
        if path in (scope,"/remote.php"+scope): continue
        assert path in (scope+"/"+leaf,"/remote.php"+scope+"/"+leaf),("out-of-scope fixture",path)
        assert leaf in {f"build{n}.apk" for n in (3,4,5,6)} and leaf not in names,("unexpected fixture",leaf)
        names.add(leaf)
    assert len(names)<=3,("active limit exceeded",len(names))
    return names
assert inventory(reader)=={f"build{n}.apk" for n in (3,4,5)}

def trash_item(n):
    root="/dav/spaces/trash-bin/"+q
    query=b"""<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:trashbin-original-location/></d:prop></d:propfind>"""
    status,_,body=call(publisher,"PROPFIND",root,query,{"Depth":"1","Content-Type":"application/xml"})
    assert status==207,("trash listing",status)
    rows=ET.fromstring(body).findall("{DAV:}response")
    items=[urlsplit(r.findtext("{DAV:}href") or "").path for r in rows
           if (r.findtext(".//{http://owncloud.org/ns}trashbin-original-location") or "").strip("/") == f"active/build{n}.apk"]
    assert len(items)==1
    assert unquote(items[0]).startswith(("/dav/spaces/trash-bin/"+space+"/",
                                         "/remote.php/dav/spaces/trash-bin/"+space+"/"))
    return items[0]

three=artifact("active",3)
for rehearsal in (True,False):
    verify_membership()
    assert inventory(reader)=={"build3.apk","build4.apk","build5.apk"}
    assert_body(reader,three,original[3])
    assert call(publisher,"DELETE",three)[0] in (200,204)
    assert inventory(reader)=={"build4.apk","build5.apk"}
    item=trash_item(3)
    if rehearsal:
        assert call(publisher,"MOVE",item,headers={"Destination":origin+three,"Overwrite":"F"})[0] in (200,201,204)
        assert inventory(reader)=={"build3.apk","build4.apk","build5.apk"}
        assert_body(reader,three,original[3])
    else:
        # Candidate bytes are held locally until retirement and independent readback.
        # This is a single-writer rehearsal, not a conditional PUT guarantee.
        verify_membership()
        candidate=artifact("active",6)
        assert call(reader,"GET",candidate)[0]==404
        # Probe the vacancy itself, not only attempts made while the directory is full.
        assert put(reader,candidate,b"uncoordinated viewer write") in (403,404)
        assert put("admin",candidate,b"removed bootstrap write") in (403,404)
        assert inventory(reader)=={"build4.apk","build5.apk"}
        assert put(publisher,candidate,original[6])==201
assert inventory(reader)=={"build4.apk","build5.apk","build6.apk"}
for n in (4,5,6): assert_body(reader,artifact("active",n),original[n])
verify_membership()
print("Project rehearsal: byte-exact restore, local staging, active counts 3→2→3, builds 4–6 independently verified.",flush=True)

# CLI smoke test via an inherited synthetic credential descriptor, no shared
# server credential. Separate empty project models the live qualification ACL.
import subprocess
import sys
from pathlib import Path
name="GoreeCloud AI APK Qualification"
status,_,res=jcall("admin","POST","/graph/v1.0/drives",{
    "name":name,"driveType":"project","quota":{"total":10485760}})
assert status==201,("CLI fixture project creation",status)
cli_space=json.loads(res)["id"]
cli_q=quote(cli_space,safe="")
data=urlencode({"space_ref":cli_space,"shareType":"7","shareWith":publisher,"role":"manager"}).encode()
status,_,res=call("admin","POST",share+"?format=json",data,
    {"Content-Type":"application/x-www-form-urlencoded","OCS-APIRequest":"true","Accept":"application/json"})
assert status==200 and str(json.loads(res)["ocs"]["meta"]["statuscode"])=="200"
status,_,res=call(publisher,"DELETE",share+"/"+cli_q+"?shareWith=admin&format=json",
    headers={"OCS-APIRequest":"true","Accept":"application/json"})
assert status==200 and str(json.loads(res)["ocs"]["meta"]["statuscode"])=="200"
cli=Path(__file__).with_name("project_fixture_cli.py")

def cli_call(user, project, *, apply=False, expect_viewer=False):
    rd,wr=os.pipe()
    payload=("Basic "+base64.b64encode((user+":"+passwords[user]).encode()).decode()+"\n").encode()
    with os.fdopen(wr,"wb") as stream:
        stream.write(payload)
    try:
        return subprocess.run(
            [sys.executable, "-I", str(cli), "--lab", "--project-id", project,
             "--publisher-id", user_ids[publisher], "--auth-fd", str(rd)]
            +(["--viewer-id",user_ids[reader]] if expect_viewer else [])+(["--apply"] if apply else []),
            pass_fds=(rd,),capture_output=True,text=True,timeout=45)
    finally:
        os.close(rd)

ready=cli_call(publisher,cli_space)
assert ready.returncode==0,("CLI preflight",ready.stderr)
assert json.loads(ready.stdout)["status"]=="ready-for-synthetic-file"
assert json.loads(ready.stdout)["write"] is False
data=urlencode({"space_ref":cli_space,"shareType":"7","shareWith":reader,"role":"viewer"}).encode()
status,_,res=call(publisher,"POST",share+"?format=json",data,
    {"Content-Type":"application/x-www-form-urlencoded","OCS-APIRequest":"true","Accept":"application/json"})
assert status==200 and str(json.loads(res)["ocs"]["meta"]["statuscode"])=="200"
unexpected=cli_call(publisher,cli_space,apply=True)
assert unexpected.returncode==1 and "grants differ from review" in unexpected.stderr
denied=cli_call(reader,cli_space,apply=True,expect_viewer=True)
assert denied.returncode==1 and "not the reviewed publisher" in denied.stderr
wrong=cli_call(publisher,space,apply=True)
assert wrong.returncode==1 and "identity does not match" in wrong.stderr
written=cli_call(publisher,cli_space,apply=True,expect_viewer=True)
assert written.returncode==0,("CLI fixture upload",written.stderr)
artifact=json.loads(written.stdout)
assert artifact["write"] is True and artifact["fixture"].startswith("rotation-cli-")
status,_,raw=call(publisher,"GET","/dav/spaces/"+cli_q+"/"+artifact["fixture"])
assert status==200 and hashlib.sha256(raw).hexdigest()==artifact["sha256"]
assert json.loads(raw)=={"format":"goreecloud-opencloud-qualification","synthetic":True}
reader_path="/dav/spaces/"+cli_q+"/"+artifact["fixture"]
assert_body(reader,reader_path,raw)
assert put(reader,reader_path,b"viewer must not overwrite") in (403,404)
assert_body(reader,reader_path,raw)
repeat=cli_call(publisher,cli_space,apply=True,expect_viewer=True)
assert repeat.returncode==1 and "verified empty" in repeat.stderr
print("Scoped CLI: preflight is read-only, wrong principal and project refused, one synthetic file read back exactly.",flush=True)
