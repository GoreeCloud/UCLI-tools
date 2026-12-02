"""Offline reproducible wheel, manifest integrity and clean-install drill.

Uses an already reviewed local build environment (pip/setuptools/wheel).
Build inputs are limited to the project metadata, license and package sources.
No credentials, private documents or external dependency fetches.
"""
import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile
from documentor import __version__

ROOT=Path(__file__).resolve().parents[1]

def run(*args,env,cwd):
    r=subprocess.run(args,env=env,cwd=cwd,capture_output=True,text=True,timeout=120)
    if r.returncode:
        raise RuntimeError("isolated wheel qualification failed: "+r.stderr[-1500:])
    return r.stdout

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    with tempfile.TemporaryDirectory(prefix="documentor-wheel-qa-") as temp:
        p=Path(temp)
        env={k:v for k,v in os.environ.items() if k not in ("PYTHONPATH","PYTHONHOME") and not k.startswith("PIP_")}
        env.update(SOURCE_DATE_EPOCH="1704067200",PYTHONHASHSEED="0",PIP_NO_INDEX="1",PIP_DISABLE_PIP_VERSION_CHECK="1")
        def build(i):
            src=p/("source"+str(i)); src.mkdir()
            for name in ("pyproject.toml","README.md","LICENSE"):
                shutil.copyfile(ROOT/name,src/name)
            pkg=src/"documentor";pkg.mkdir()
            for file in sorted((ROOT/"documentor").glob("*.py")):
                shutil.copyfile(file,pkg/file.name)
            dst=p/("wheel"+str(i));dst.mkdir()
            run(sys.executable,"-m","pip","wheel","--no-deps","--no-build-isolation","--no-index","--wheel-dir",str(dst),str(src),env=env,cwd=p)
            files=list(dst.glob("*.whl"))
            assert len(files)==1
            return files[0]
        a,b=build(1),build(2)
        raw=a.read_bytes()
        assert raw==b.read_bytes(),"wheel is not reproducible in the same build environment"
        with zipfile.ZipFile(a) as z:
            names=z.namelist()
            assert len(names)==len(set(names))
            records=[n for n in names if n.endswith(".dist-info/RECORD")]
            assert len(records)==1
            rows=list(csv.reader(io.StringIO(z.read(records[0]).decode("utf-8"))))
            assert {r[0] for r in rows}==set(names)
            expected={"documentor/"+x.name for x in (ROOT/"documentor").glob("*.py")}
            assert {n for n in names if n.startswith("documentor/")}==expected
            assert all(n in expected or ".dist-info/" in n for n in names)
            for name,hashval,size in rows:
                if name==records[0]:
                    assert not hashval and not size
                    continue
                content=z.read(name)
                assert int(size)==len(content)
                assert hashval=="sha256="+base64.urlsafe_b64encode(hashlib.sha256(content).digest()).decode().rstrip("=")
        run(sys.executable,"-m","venv",str(p/"venv"),env=env,cwd=p)
        py=str(p/"venv/bin/python")
        run(py,"-m","pip","install","--no-deps","--no-index",str(a),env=env,cwd=p)
        cli=str(p/"venv/bin/documentor")
        assert run(cli,"--version",env=env,cwd=p).strip()==__version__
        info=json.loads(run(cli,"formats",env=env,cwd=p))
        assert info["version"]==__version__
        workspace=p/"workspace";workspace.mkdir(mode=0o700)
        source=json.dumps({"sheets":[{"name":"Test","rows":[["Item"],["Value"]]}]})
        file=p/"source.txt";file.write_text(source)
        created=json.loads(run(cli,"--root",str(workspace),"create","test.xlsx","--managed","--text-file",str(file),env=env,cwd=p))
        actual=json.loads(run(cli,"--root",str(workspace),"read","test.xlsx",env=env,cwd=p))
        assert actual["revision"]==created["revision"] and actual["text"]==source
        print("PASS reproducible wheel, complete RECORD hashes, offline clean installation, managed XLSX smoke test")
        print(a.name,"sha256",digest(raw))

if __name__=="__main__": main()
