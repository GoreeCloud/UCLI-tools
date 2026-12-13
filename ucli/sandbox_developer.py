"""Reconciled fixed developer profiles from the earlier sandbox draft.

No recursive workspace copying or arbitrary command dispatch. Syntax checking\nnever executes source; the explicit test profile runs reviewed Python.
"""
import base64
import json
import os
import re
import subprocess
import sys
import tempfile

from . import sandbox_lab as lab, resource_guard as guard, sandbox_workspace as workspace

UNIT = re.compile(r"ucli-resource-[0-9a-f]{32}\.service\Z")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,47}\.py\Z")
STATES = {"active":"active","activating":"transitioning","deactivating":"transitioning",
          "reloading":"transitioning","refreshing":"transitioning","maintenance":"transitioning",
          "inactive":"inactive","failed":"failed"}
MAX_UNITS = 128
MAX_REPORT = 65536
MAX_FILES = 8
MAX_BYTES = 256*1024

WORKER = """import base64,json,sys
files=json.load(sys.stdin)
count=0
for item in files:
    try:
        compile(base64.b64decode(item,validate=True),'reviewed.py','exec',dont_inherit=True)
    except (SyntaxError,ValueError,UnicodeError):
        break
    count+=1
print(json.dumps({'compiled':count},separators=(',',':')))
"""


def _summarize(raw):
    rows=json.loads(raw,object_pairs_hook=lab._unique_pairs)
    if not isinstance(rows,list) or len(rows)>MAX_UNITS:
        raise ValueError("invalid lifecycle inventory")
    counts=dict.fromkeys(("active","transitioning","inactive","failed"),0)
    seen=set()
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError("invalid lifecycle row")
        unit,active=row.get("unit"),row.get("active")
        if (not isinstance(unit,str) or not UNIT.fullmatch(unit) or unit in seen
                or row.get("load")!="loaded" or not isinstance(active,str) or active not in STATES):
            raise ValueError("invalid lifecycle row")
        seen.add(unit)
        counts[STATES[active]]+=1
    return counts


def monitor():
    kind="sandbox-lifecycle-observation"
    fields={"automatic_repair":False,"host_wide_health_verified":False}
    try:
        env=guard._environment()
        with tempfile.TemporaryFile() as out:
            result=subprocess.run([str(guard.CTL),"--user","list-units","ucli-resource-*.service",
                                   "--all","--type=service","--no-pager","--output=json"],
                                  env=env,cwd="/",stdin=subprocess.DEVNULL,stdout=out,
                                  stderr=subprocess.DEVNULL,timeout=3,check=False,
                                  preexec_fn=lab._limits)
            out.seek(0)
            raw=out.read(MAX_REPORT+1)
        if result.returncode or len(raw)>MAX_REPORT:
            raise ValueError("lifecycle readback refused")
        counts=_summarize(raw)
        return lab.receipt(kind,"complete" if not counts["failed"] else "failed-units-observed",
                           observed=True,counts=counts,idle=sum(counts.values())==0,**fields)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return lab.receipt(kind,"unavailable-or-refused",observed=False,**fields)


def _load(root,manifest,pin,*,tests=False):
    if sys.platform!="linux" or os.getuid()==0:
        raise ValueError("non-root Linux required")
    directory,before=workspace._root(root)
    model=json.loads(lab._private_bytes(manifest,pin),object_pairs_hook=lab._unique_pairs)
    keys={"schema_version","files","test_modules","expected_tests"} if tests else {"schema_version","files"}
    if (not isinstance(model,dict) or set(model)!=keys
            or type(model["schema_version"]) is not int or model["schema_version"]!=1
            or not isinstance(model["files"],list) or not 1<=len(model["files"])<=MAX_FILES):
        raise ValueError("invalid source manifest")
    names=set()
    files={}
    total=0
    for item in model["files"]:
        if (not isinstance(item,dict) or set(item)!={"name","sha256"}
                or not isinstance(item["name"],str) or not NAME.fullmatch(item["name"])
                or item["name"] in names or not workspace._pin(item["sha256"])):
            raise ValueError("invalid source entry")
        names.add(item["name"])
        data=lab._private_bytes(directory/item["name"],item["sha256"])
        total+=len(data)
        if total>MAX_BYTES:
            raise ValueError("source budget")
        files[item["name"]]=base64.b64encode(data).decode("ascii")
    if lab._identity(directory.lstat())!=lab._identity(before) or directory.resolve(strict=True)!=directory:
        raise ValueError("source directory changed")
    if tests:
        modules=model["test_modules"]
        if (not isinstance(modules,list) or not 1<=len(modules)<=MAX_FILES
                or any(not isinstance(n,str) or not n.startswith("test_") or n not in files for n in modules)
                or len(set(modules))!=len(modules)
                or type(model["expected_tests"]) is not int or not 1<=model["expected_tests"]<=64):
            raise ValueError("invalid test selection")
        return {"files":files,"test_modules":modules,"expected_tests":model["expected_tests"]},total
    return list(files.values()),total


def python_check(root,manifest,manifest_sha256):
    kind="sandbox-guarded-python-syntax"
    fields={"source_executed":False,"source_imported":False,"bytecode_exported":False}
    try:
        files,total=_load(root,manifest,manifest_sha256)
        args=lab._base()+["--remount-ro","/","--","/usr/bin/python3","-I","-B","-S","-c",WORKER]
        status,raw=guard._run_isolated(args,json.dumps(files,separators=(",",":")).encode("ascii"),timeout=30)
        if status!="complete":
            return guard._receipt(kind,status,**fields)
        model=json.loads(raw,object_pairs_hook=lab._unique_pairs)
        if (not isinstance(model,dict) or set(model)!={"compiled"} or type(model["compiled"]) is not int
                or not 0<=model["compiled"]<=len(files)):
            raise ValueError("invalid syntax result")
        if model["compiled"]!=len(files):
            return guard._receipt(kind,"syntax-rejected",files_compiled=model["compiled"],
                                  failed_file_index=model["compiled"]+1,**fields)
        return guard._receipt(kind,"complete",manifest_sha256=manifest_sha256,
                              files_compiled=len(files),input_bytes=total,**fields)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return guard._receipt(kind,"unavailable-or-refused",**fields)


TEST_WORKER = r"""import base64,io,json,os,pathlib,sys,unittest
job=json.load(sys.stdin)
root=pathlib.Path('/tmp/testlab')
root.mkdir(mode=0o700)
for name,encoded in job['files'].items():
    raw=base64.b64decode(encoded,validate=True)
    compile(raw,name,'exec',dont_inherit=True)
    with (root/name).open('xb') as stream:
        stream.write(raw)
# Suppress reviewed code output and runner details. The saved receipt fd is
# not a security boundary against the reviewed code itself.
receipt=os.dup(1)
null=os.open('/dev/null',os.O_RDWR)
os.dup2(null,1)
os.dup2(null,2)
os.close(null)
os.chdir(root)
sys.path.insert(0,str(root))
suite=unittest.TestSuite()
loader=unittest.TestLoader()
for filename in job['test_modules']:
    module=__import__(filename[:-3])
    if pathlib.Path(module.__file__)!=root/filename:
        raise ValueError()
    suite.addTests(loader.loadTestsFromModule(module))
count=suite.countTestCases()
if loader.errors or count!=job['expected_tests']:
    os.write(receipt,b'{"discovery_matches":false}')
else:
    result=unittest.TextTestRunner(stream=sys.stderr,verbosity=0).run(suite)
    data={'discovery_matches':True,'tests_run':result.testsRun,
          'failures':len(result.failures),'errors':len(result.errors),
          'skipped':len(result.skipped),'expected_failures':len(result.expectedFailures),
          'unexpected_successes':len(result.unexpectedSuccesses),
          'successful':result.wasSuccessful()}
    os.write(receipt,json.dumps(data,separators=(',',':')).encode('ascii'))
os.close(receipt)
"""


def python_test(root,manifest,manifest_sha256):
    """Execute only explicitly selected, reviewed test modules."""
    kind="sandbox-guarded-python-unittest"
    fields={"reviewed_code_execution":True,"test_integrity_independently_verified":False,
            "host_workspace_mounted":False,"dependencies_installed":False}
    try:
        job,total=_load(root,manifest,manifest_sha256,tests=True)
        args=lab._base()+["--remount-ro","/","--","/usr/bin/python3","-I","-B","-S","-c",TEST_WORKER]
        status,raw=guard._run_isolated(args,json.dumps(job,separators=(",",":")).encode("ascii"),timeout=30)
        if status!="complete":
            return guard._receipt(kind,status,**fields)
        model=json.loads(raw,object_pairs_hook=lab._unique_pairs)
        if model=={"discovery_matches":False} and model["discovery_matches"] is False:
            return guard._receipt(kind,"test-discovery-mismatch",**fields)
        keys={"tests_run","failures","errors","skipped","expected_failures","unexpected_successes"}
        if (not isinstance(model,dict) or set(model)!=keys|{"discovery_matches","successful"}
                or model["discovery_matches"] is not True or type(model["successful"]) is not bool
                or any(type(model[k]) is not int or not 0<=model[k]<=256 for k in keys)):
            raise ValueError("invalid test result")
        if (not model["successful"] or model["tests_run"]!=job["expected_tests"]
                or any(model[k] for k in keys-{"tests_run"})):
            return guard._receipt(kind,"tests-not-passed",**{k:model[k] for k in sorted(keys)},**fields)
        return guard._receipt(kind,"complete",manifest_sha256=manifest_sha256,input_bytes=total,
                              tests_run=model["tests_run"],**fields)
    except (OSError,ValueError,RecursionError,subprocess.SubprocessError):
        return guard._receipt(kind,"unavailable-or-refused",**fields)
