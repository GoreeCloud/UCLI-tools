import base64,hashlib,http.client,json,os,pathlib,ssl,subprocess,tempfile,time
with tempfile.TemporaryDirectory(prefix='dav-fixture-',dir='/tmp') as tmp:
 d=pathlib.Path(tmp); served=d/'served';served.mkdir();(served/'folder').mkdir()
 data=b'GoreeCloud independent WebDAV fixture\n'
 (served/'file.txt').write_bytes(data);(served/'folder'/'nested.txt').write_bytes(b'not a direct child')
 cert=d/'cert.pem';key=d/'key.pem'
 subprocess.run(['openssl','req','-config','/dev/null','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1','-keyout',str(key),'-out',str(cert)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 # Fictional credentials only; the process has no host home or external network.
 port=18443;root=f'https://127.0.0.1:{port}/'
 args=['/rclone','serve','webdav',str(served),'--addr',f'127.0.0.1:{port}','--read-only','--config','/dev/null','--cert',str(cert),'--key',str(key),'--user','fixture','--pass','fixture-only']
 with (d/'server.log').open('wb') as log:
  p=subprocess.Popen(args,stdout=log,stderr=log)
  try:
   ctx=ssl.create_default_context(cafile=str(cert))
   def request(method,path,auth=False):
    c=http.client.HTTPSConnection('127.0.0.1',port,context=ctx,timeout=3)
    try:
     headers={'Depth':'1'}
     if auth:headers['Authorization']='Basic '+base64.b64encode(b'fixture:fixture-only').decode()
     c.request(method,path,headers=headers);r=c.getresponse();return r.status,r.read(65537)
    finally:c.close()
   for i in range(40):
    if p.poll() is not None:raise RuntimeError('server exited: '+(d/'server.log').read_text()[:400])
    try:
     if request('GET','/file.txt')[0]==401:break
    except OSError:time.sleep(.1)
   else:raise RuntimeError('server unavailable')
   assert request('GET','/file.txt',True)==(200,data)
   env=dict(os.environ,SSL_CERT_FILE=str(cert))
   def call(args,success):
    r=subprocess.run(['/work/gc-adm']+args,env=env,capture_output=True,text=True,timeout=12)
    assert (r.returncode==0)==success,(r.returncode,r.stderr[:400])
    return r.stdout
   call(['dav','list',root],False)
   cf=d/'credential.json'
   def cred(url):cf.write_text(json.dumps({'url':url,'type':'basic','username':'fixture','password':'fixture-only'}));cf.chmod(0o600)
   cred(root)
   rows=json.loads(call(['dav','list','--credential-file',str(cf),root],True))
   assert len(rows)==2,rows
   by={x['url']:x for x in rows}
   assert by[root+'file.txt']['collection'] is False and by[root+'file.txt']['size_bytes']==len(data)
   assert by[root+'folder/']['collection'] is True
   print('PASS independent rclone HTTPS WebDAV Depth 1 and Basic authentication; no nested resources')
   url=root+'file.txt';out=d/'received'
   call(['get','--credential-file',str(cf),'--sha256',hashlib.sha256(data).hexdigest(),'--max-mib','1','--out',str(out),url],False)
   cred(url)
   call(['get','--credential-file',str(cf),'--sha256',hashlib.sha256(data).hexdigest(),'--max-mib','1','--out',str(out),url],True)
   assert out.read_bytes()==data
   call(['get','--credential-file',str(cf),'--sha256',hashlib.sha256(data).hexdigest(),'--max-mib','1','--out',str(out),url],False)
   assert out.read_bytes()==data and (served/'file.txt').read_bytes()==data
   print('PASS exact URL binding, independent file checksum and no-clobber')
  finally:
   p.terminate()
   try:p.wait(timeout=5)
   except subprocess.TimeoutExpired:p.kill();p.wait()
print('DAV_INDEPENDENT_FIXTURE_PASS')
