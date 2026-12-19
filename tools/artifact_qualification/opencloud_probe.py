import base64,json,os,ssl,time,urllib.request,urllib.error
# No operator-supplied URL; run only inside the launcher's private network namespace.
with open("/proc/net/dev", encoding="ascii") as interfaces:
    assert [line.split(":", 1)[0].strip() for line in list(interfaces)[2:]] == ["lo"]
assert os.readlink("/proc/self/ns/net") != os.environ["PARENT_NETNS"]
pid = int(os.environ["LAB_SERVER_PID"])
with open(f"/proc/{pid}/cmdline", "rb") as proc:
    assert proc.read().split(b"\0")[:2] == [os.fsencode(os.path.join(os.environ["HOME"], "opencloud")), b"server"]
origin="https://localhost:19200"
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl._create_unverified_context())) # Disposable namespace only
auth=base64.b64encode(("admin:"+os.environ["LAB_PASSWORD"]).encode()).decode()
def call(method,path,body=None,headers=None):
    req=urllib.request.Request(origin+path,data=body,method=method,
                               headers={"Authorization":"Basic "+auth,**(headers or {})})
    try:
        with opener.open(req,timeout=3) as r: return r.status,r.headers,r.read(100000)
    except urllib.error.HTTPError as e:
        return e.code,e.headers,e.read(100000)
for n in range(45):
    try:
        status,headers,body=call("GET","/graph/v1.0/me/drives")
        if status==200: break
    except OSError: pass
    time.sleep(1)
else: raise SystemExit(f"Isolated service did not answer authenticated drive lookup; status={locals().get('status')}")
drives=json.loads(body)["value"]
print("Disposable service authenticated:",sorted(d["driveType"] for d in drives))
print("Scope host and sandbox validated; no external credentials or files.")

from urllib.parse import quote,urlsplit,unquote
from xml.etree import ElementTree as ET
space=next(d["id"] for d in drives if d["driveType"]=="personal")
spaceq=quote(space,safe="")
base="/dav/spaces/"+spaceq+"/"
trash="/dav/spaces/trash-bin/"+spaceq
prefix="rotation-qa"
for _ in range(25):
    ready,_,_=call("PROPFIND",base,headers={"Depth":"0"})
    if ready==207:
        break
    time.sleep(1)
else:
    raise SystemExit(f"Disposable storage not ready: {ready}")
created=call("MKCOL",base+prefix)[0]
assert created == 201, ("synthetic folder creation",created)
a=base+prefix+"/seed-a.apk"
b=base+prefix+"/seed-b.apk"
original=b"synthetic format; no actual APK content\x00\r\n"
conflict=b"disposable conflict bytes\x00"
def put(p, data, extra=None):
    return call("PUT",p,data,{"Content-Type":"application/octet-stream",**(extra or {})})[0]
def get(p):
    code, headers, body=call("GET",p)
    return code, headers.get("ETag"), body
def deletion(p, tag):
    return call("DELETE",p,headers={"If-Match":tag})[0]
def trash_item(name):
    query=b"""<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><oc:trashbin-original-filename/><oc:trashbin-original-location/></d:prop></d:propfind>"""
    status,_,body=call("PROPFIND",trash,query,{"Depth":"1","Content-Type":"application/xml"})
    assert status==207,("trash listing",status)
    tree=ET.fromstring(body)
    items=[]
    for row in tree.findall("{DAV:}response"):
        orig=row.findtext(".//{http://owncloud.org/ns}trashbin-original-location")
        if orig and orig.strip("/") == prefix+"/"+name:
            href=row.findtext("{DAV:}href")
            p=urlsplit(href)
            assert not p.netloc or p.netloc==urlsplit(origin).netloc
            assert not p.query and not p.fragment
            assert unquote(p.path).startswith(("/dav/spaces/trash-bin/"+space+"/","/remote.php/dav/spaces/trash-bin/"+space+"/")), "not the bound trash scope"
            assert ".." not in unquote(p.path).split("/")
            items.append(p.path)
    assert len(items)==1,("unique exact trash item",len(items))
    return items[0]
def restore(item,p):
    return call("MOVE",item,headers={"Destination":origin+p,"Overwrite":"F"})[0]
assert put(a,original,{"If-None-Match":"*"})==201
status,etag,_=get(a)
assert status==200 and etag
upload_conflict=put(a,conflict,{"If-None-Match":"*"})
same=get(a)[2]==original
print("If-None-Match occupied upload:",upload_conflict,"original bytes intact:",same,flush=True)
# Separate fixture keeps the restore probe independent of the upload collision result.
assert put(b,original,{"If-None-Match":"*"})==201
status,etag,_=get(b)
assert status==200 and etag
stale=deletion(b,'"nonmatching-synthetic-etag"')
after_stale=get(b)[0]
print("If-Match stale retirement:",stale,"source still present:",after_stale==200,flush=True)
if after_stale==200:
    assert deletion(b,etag) in (200,204)
else:
    assert after_stale==404 and stale in (200,204)
assert get(b)[0]==404
item=trash_item("seed-b.apk")
assert put(b,conflict,{"If-None-Match":"*"})==201
occupied_restore=restore(item,b)
restored_conflict=get(b)
print("Overwrite:F occupied trash restore:",occupied_restore,"occupant intact:",restored_conflict[2]==conflict,flush=True)
if restored_conflict[2]==conflict and occupied_restore not in (200,201,204):
    assert restored_conflict[1] and deletion(b,restored_conflict[1]) in (200,204)
    assert get(b)[0]==404
    # The name is reused; retain and verify the original exact Trash item identifier.
    restored=restore(item,b)
else:
    restored=occupied_restore
status,_,body=get(b)
print("Exact original bytes recovered:",restored in (200,201,204) and status==200 and body==original,flush=True)
assert status==200 and body==original

source=base+prefix+"/staged.apk"
destination=base+prefix+"/destination.apk"
assert put(source,original)==201 and put(destination,conflict)==201
move_status=call("MOVE",source,headers={"Overwrite":"F","Destination":origin+destination})[0]
print("Overwrite:F occupied ordinary MOVE:",move_status,"both unchanged:",
      get(source)[2]==original and get(destination)[2]==conflict,flush=True)
new_destination=base+prefix+"/unoccupied.apk"
if get(source)[0]==200:
    stale_move=call("MOVE",source,headers={"Overwrite":"F","Destination":origin+new_destination,
                                          "If-Match":'"nonmatching-synthetic-etag"'})[0]
    print("If-Match stale ordinary MOVE:",stale_move,"source remains:",get(source)[0]==200,flush=True)

locked=base+prefix+"/locked.apk"
assert put(locked,original)==201
lock_xml=b"""<d:lockinfo xmlns:d="DAV:"><d:lockscope><d:exclusive/></d:lockscope><d:locktype><d:write/></d:locktype><d:owner>synthetic-qualification</d:owner></d:lockinfo>"""
lc,lh,_=call("LOCK",locked,lock_xml,{"Depth":"0","Timeout":"Second-60","Content-Type":"application/xml"})
print("Exclusive WebDAV LOCK:",lc,"lock token returned:",bool(lh.get("Lock-Token")),flush=True)
if lc in (200,201) and lh.get("Lock-Token"):
    blocked=call("DELETE",locked)[0]
    print("DELETE without lock token:",blocked,"source remains:",get(locked)[0]==200,flush=True)

    token=lh.get("Lock-Token")
    assert token.startswith("<") and token.endswith(">")
    current=get(locked)[1]
    assert current
    wrong_if=f"({token} [\"nonmatching-synthetic-etag\"])"
    guarded_stale=call("DELETE",locked,headers={"If":wrong_if})[0]
    survives=get(locked)[0]==200
    print("DAV If token plus stale ETag:",guarded_stale,"source remains:",survives,flush=True)
    if survives:
        print("DAV If token plus current ETag:",
              call("DELETE",locked,headers={"If":f"({token} [{current}])"})[0],flush=True)
folder=base+"lock-scope/"
assert call("MKCOL",folder)[0]==201
lc,lh,_=call("LOCK",folder,lock_xml,{"Depth":"infinity","Timeout":"Second-60","Content-Type":"application/xml"})
print("Depth-infinity publication-folder lock:",lc,"token returned:",bool(lh.get("Lock-Token")),flush=True)
if lc in (200,201) and lh.get("Lock-Token"):
    name=folder+"uncoordinated.apk"
    uncoordinated=put(name,conflict)
    print("Uncoordinated create under publication-folder lock:",uncoordinated,"file absent:",get(name)[0]==404,flush=True)

graph_name="graph-guard.apk"
graph_target=base+prefix+"/"+graph_name
assert put(graph_target,original)==201
graph_drive="/graph/v1.0/drives/"+spaceq
lookup,_,info=call("GET",graph_drive+"/root:/"+prefix+"/"+graph_name)
print("Graph exact item lookup:",lookup,flush=True)
if lookup==200:
    ident=quote(json.loads(info)["id"],safe="")
    graph_stale,_,_=call("DELETE",graph_drive+"/items/"+ident,
                         headers={"If-Match":'"nonmatching-synthetic-etag"'})
    print("Graph If-Match stale item retirement:",graph_stale,
          "source remains:",get(graph_target)[0]==200,flush=True)
