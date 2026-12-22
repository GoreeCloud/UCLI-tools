"""Bounded local DOM actions over Chromium's private DevTools pipe."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from . import browser_guard as guard, browser_system as browser, sandbox_lab as lab

ID = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}\Z")
MAX_STEPS = 12
MAX_TEXT = 512

# Fixed worker source. User values are JSON literals, never executable source.
WORKER = r'''import fcntl, json, os, select, signal, sys, time
from pathlib import Path
deadline=time.monotonic()+23
job=json.load(sys.stdin)
Path('/tmp/fixture.html').write_bytes(bytes.fromhex(job['html']))
r1,w1=os.pipe()
r2,w2=os.pipe()
pid=os.fork()
if pid==0:
    try:
        a=fcntl.fcntl(r1,fcntl.F_DUPFD_CLOEXEC,10)
        b=fcntl.fcntl(w2,fcntl.F_DUPFD_CLOEXEC,10)
        os.dup2(a,3)
        os.dup2(b,4)
        null=os.open('/dev/null',os.O_RDWR)
        os.dup2(null,0)
        os.dup2(null,1)
        os.closerange(5,512)
        argv=['/usr/lib/chromium/chromium','--headless','--no-first-run',
              '--no-default-browser-check','--disable-background-networking',
              '--disable-dev-shm-usage','--disable-gpu','--remote-debugging-pipe',
              '--user-data-dir=/tmp/home/profile','about:blank']
        os.execv(argv[0],argv)
    except BaseException:
        os._exit(75)
os.close(r1)
os.close(w2)
os.set_blocking(w1,False)
os.set_blocking(r2,False)
seq=0
buf=b''
received=0
frames=0

def remaining():
    t=deadline-time.monotonic()
    if t<=0:
        raise TimeoutError()
    return t

def send(method,params=None,session=None):
    global seq
    seq+=1
    msg={'id':seq,'method':method,'params':params or {}}
    if session is not None:
        msg['sessionId']=session
    data=json.dumps(msg,ensure_ascii=True,separators=(',',':')).encode('ascii')+b'\0'
    while data:
        if not select.select([],[w1],[],remaining())[1]:
            raise TimeoutError()
        data=data[os.write(w1,data):]
    return seq

def call(method,params=None,session=None):
    global buf,received,frames
    wanted=send(method,params,session)
    while True:
        remaining()
        while b'\0' not in buf:
            if not select.select([r2],[],[],remaining())[0]:
                raise TimeoutError()
            part=os.read(r2,65536)
            if not part:
                raise ValueError()
            received+=len(part)
            buf+=part
            if received>4194304 or len(buf)>1048576:
                raise ValueError()
        raw,buf=buf.split(b'\0',1)
        frames+=1
        if frames>512:
            raise ValueError()
        msg=json.loads(raw)
        if not isinstance(msg,dict):
            raise ValueError()
        if 'id' not in msg:
            continue
        if msg['id']!=wanted or msg.get('sessionId')!=session or 'error' in msg:
            raise ValueError()
        result=msg.get('result')
        if not isinstance(result,dict):
            raise ValueError()
        return result

def evaluate(expression,context):
    result=call('Runtime.evaluate',{'expression':expression,'contextId':context,
                'returnByValue':True,'awaitPromise':False},session)
    if 'exceptionDetails' in result:
        raise ValueError()
    value=result.get('result',{}).get('value')
    if type(value) is not bool:
        raise ValueError()
    return value

ACTION = """(function(step){
    if(location.href !== 'file:///tmp/fixture.html' || document.readyState !== 'complete') return false;
    const nodes=document.querySelectorAll('#'+step.target);
    if(nodes.length!==1) return false;
    const el=nodes[0];
    if(step.operation==='assert-text') return el.textContent===step.text;
    if(step.operation==='assert-value') return el instanceof HTMLInputElement &&
        ['text','search'].includes(el.type) && el.value===step.text;
    if(step.operation==='fill-text'){
        if(!(el instanceof HTMLInputElement) || !['text','search'].includes(el.type) ||
           el.disabled || el.readOnly) return false;
        const setter=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
        el.focus(); setter.call(el,step.text);
        el.dispatchEvent(new Event('input',{bubbles:true}));
        el.dispatchEvent(new Event('change',{bubbles:true}));
        return el.value===step.text;
    }
    if(step.operation==='click-button'){
        if(!(el instanceof HTMLButtonElement) || el.type!=='button' || el.disabled) return false;
        el.click(); return true;
    }
    return false;
})"""
completed=0
reaped=False
try:
    target=call('Target.createTarget',{'url':'about:blank'})['targetId']
    session=call('Target.attachToTarget',{'targetId':target,'flatten':True})['sessionId']
    nav=call('Page.navigate',{'url':'file:///tmp/fixture.html'},session)
    if nav.get('errorText'):
        raise ValueError()
    while True:
        tree=call('Page.getFrameTree',{},session)['frameTree']['frame']
        if tree.get('url')=='file:///tmp/fixture.html':
            context=call('Page.createIsolatedWorld',{'frameId':tree['id'],'worldName':'ucli-fixed-actions'},session)['executionContextId']
            if evaluate("location.href === 'file:///tmp/fixture.html' && document.readyState === 'complete'",context):
                break
        time.sleep(min(0.05,remaining()))
    for step in job['steps']:
        if not evaluate(ACTION+'('+json.dumps(step,ensure_ascii=True)+')',context):
            break
        completed+=1
    if not evaluate("location.href === 'file:///tmp/fixture.html' && document.readyState === 'complete'",context):
        raise ValueError()
    observation=None
    if job.get('observe_renderer') is True:
        if completed!=len(job['steps']):
            raise ValueError()
        rows=call('SystemInfo.getProcessInfo')['processInfo']
        if not isinstance(rows,list) or not 1<=len(rows)<=128:
            raise ValueError()
        seen=set()
        browser_row=None
        renderers=[]
        for row in rows:
            if not isinstance(row,dict):
                raise ValueError()
            role=row.get('type')
            if role not in ('browser','renderer'):
                continue
            ident=row.get('id')
            if type(ident) is not int or not 1<=ident<=4194304 or ident in seen:
                raise ValueError()
            seen.add(ident)
            path=Path('/proc')/str(ident)/'status'
            with path.open('rb') as stream:
                raw=stream.read(65537)
            if len(raw)>65536:
                raise ValueError()
            fields={}
            for line in raw.decode('ascii').splitlines():
                key,sep,value=line.partition(':')
                if not sep or key in fields:
                    raise ValueError()
                fields[key]=value.strip()
            pids=[int(x) for x in fields['NSpid'].split()]
            if not pids or pids[0]!=ident or any(x<=0 for x in pids):
                raise ValueError()
            if fields['NoNewPrivs']!='1' or any(int(fields[k],16)!=0 for k in ('CapEff','CapPrm','CapInh','CapAmb')):
                raise ValueError()
            mode=int(fields['Seccomp'])
            filters=int(fields['Seccomp_filters'])
            if mode not in (0,1,2) or not 0<=filters<=128:
                raise ValueError()
            record=(len(pids),mode,filters)
            if role=='browser':
                if ident!=pid or browser_row is not None:
                    raise ValueError()
                browser_row=record
            else:
                renderers.append(record)
        if browser_row is None or not 1<=len(renderers)<=32:
            raise ValueError()
        if any(depth<=browser_row[0] or mode!=2 or filters<=browser_row[2]
               for depth,mode,filters in renderers):
            raise ValueError()
        observation={'renderer_count':len(renderers),'zero_capabilities':True,
                     'no_new_privileges':True,'additional_seccomp_filters':True,
                     'deeper_pid_namespace':True}
    send('Browser.close')
    while True:
        done,status=os.waitpid(pid,os.WNOHANG)
        if done:
            reaped=True
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status)!=0:
                raise ValueError()
            break
        time.sleep(min(0.05,remaining()))
finally:
    os.close(w1)
    os.close(r2)
    if not reaped:
        try:
            os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid,0)
result={'completed':completed}
if observation is not None:
    result['renderer_observation']=observation
print(json.dumps(result,separators=(',',':')))
'''


def _steps(model):
    if (not isinstance(model,dict) or set(model)!={"schema_version","steps"}
            or type(model["schema_version"]) is not int or model["schema_version"]!=1
            or not isinstance(model["steps"],list) or not 1<=len(model["steps"])<=MAX_STEPS):
        raise ValueError("invalid action plan")
    for step in model["steps"]:
        if not isinstance(step,dict):
            raise ValueError("invalid action")
        op=step.get("operation")
        target=step.get("target")
        if not isinstance(target,str) or not ID.fullmatch(target):
            raise ValueError("literal ID required")
        if op=="click-button":
            if set(step)!={"operation","target"}:
                raise ValueError("invalid click")
        elif op in ("fill-text","assert-value","assert-text"):
            if (set(step)!={"operation","target","text"} or not isinstance(step["text"],str)
                    or len(step["text"])>MAX_TEXT or any(ord(c)<32 for c in step["text"])):
                raise ValueError("invalid text")
            step["text"].encode("utf-8")
        else:
            raise ValueError("unsupported action")
    return model["steps"]


def _invoke(html,steps,pin,*,observe_renderer=False):
    browser._verify(pin)
    args=lab._base(browser=True)
    if Path("/etc/fonts").is_dir():
        args += ["--ro-bind","/etc/fonts","/etc/fonts"]
    args += ["--remount-ro","/","--","/usr/bin/python3","-I","-B","-S","-c",WORKER]
    job={"html":html.hex(),"steps":steps}
    if observe_renderer:
        job["observe_renderer"]=True
    data=json.dumps(job,ensure_ascii=True,separators=(",",":")).encode("ascii")
    status,raw=guard._execute(args,data)
    browser._verify(pin)
    return status,raw


def _execute(html,steps,pin):
    status,raw=_invoke(html,steps,pin)
    if status!="complete":
        return status,0
    model=json.loads(raw,object_pairs_hook=lab._unique_pairs)
    if (not isinstance(model,dict) or set(model)!={"completed"} or type(model["completed"]) is not int
            or not 0<=model["completed"]<=len(steps)):
        return "unexpected-result",0
    return ("complete" if model["completed"]==len(steps) else "action-failed"),model["completed"]


def _receipt(kind,status,**fields):
    return guard._receipt(kind,status,control_transport="private-cdp-pipe",
                          network_endpoint_exposed=False,persistent_session=False,
                          trusted_input_events=False,**fields)


FIXTURE=b"""<!doctype html><input id="entry" type="text"><button id="apply" type="button">Apply</button>
<p id="result">pending</p><script>document.getElementById('apply').onclick=()=>{document.getElementById('result').textContent=document.getElementById('entry').value}</script>"""
FIXTURE_STEPS=[{"operation":"fill-text","target":"entry","text":"ucli-interactive-verified"},
               {"operation":"assert-value","target":"entry","text":"ucli-interactive-verified"},
               {"operation":"click-button","target":"apply"},
               {"operation":"assert-text","target":"result","text":"ucli-interactive-verified"}]


def fixture(browser_sha256):
    kind="headless-guarded-interactive-fixture"
    try:
        status,completed=_execute(FIXTURE,FIXTURE_STEPS,browser_sha256)
        return _receipt(kind,status,steps_completed=completed)
    except (OSError,ValueError,KeyError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused")


def interact(path,expected_sha256,browser_sha256,plan_path,plan_sha256):
    kind="headless-guarded-interactive-workflow"
    try:
        if sys.platform!="linux" or os.getuid()==0:
            raise ValueError("non-root Linux required")
        data=lab._private_bytes(path,expected_sha256)
        steps=_steps(json.loads(lab._private_bytes(plan_path,plan_sha256),object_pairs_hook=lab._unique_pairs))
        admitted=fixture(browser_sha256)
        if not admitted["ok"]:
            return _receipt(kind,admitted["status"],steps_completed=0)
        status,completed=_execute(data,steps,browser_sha256)
        if status!="complete":
            return _receipt(kind,status,steps_completed=completed)
        return _receipt(kind,status,steps_completed=completed,input_sha256=expected_sha256,plan_sha256=plan_sha256)
    except (OSError,ValueError,KeyError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused")


def renderer_probe(browser_sha256):
    """Observe native renderer process controls during the fixed fixture only."""
    kind="headless-guarded-renderer-observation"
    try:
        status,raw=_invoke(FIXTURE,FIXTURE_STEPS,browser_sha256,observe_renderer=True)
        if status!="complete":
            return _receipt(kind,status,renderer_controls_observed=False)
        model=json.loads(raw,object_pairs_hook=lab._unique_pairs)
        if (not isinstance(model,dict) or set(model)!={"completed","renderer_observation"}
                or type(model["completed"]) is not int or model["completed"]!=len(FIXTURE_STEPS)):
            raise ValueError("invalid observation")
        result=model["renderer_observation"]
        checks={"zero_capabilities","no_new_privileges","additional_seccomp_filters","deeper_pid_namespace"}
        if (not isinstance(result,dict) or set(result)!=checks|{"renderer_count"}
                or type(result["renderer_count"]) is not int or not 1<=result["renderer_count"]<=32
                or any(result[key] is not True for key in checks)):
            raise ValueError("invalid renderer controls")
        return _receipt(kind,"complete",renderer_controls_observed=True,**result)
    except (OSError,ValueError,KeyError,RecursionError,subprocess.SubprocessError):
        return _receipt(kind,"unavailable-or-refused",renderer_controls_observed=False)
