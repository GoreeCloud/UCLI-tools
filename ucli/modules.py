"""Dispatch only explicit local module entry points; no shell evaluation."""
import os
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]

def dispatch(name,args):
    if name=="documentor":
        path=ROOT/"tools/documentor"
        if not (path/"documentor/__main__.py").is_file():
            print("UCLI Documentor module source unavailable",file=sys.stderr)
            return 1
        # Isolated interpreter, explicit trusted checkout package path.
        code="import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_module('documentor',run_name='__main__')"
        command=[sys.executable,"-I","-B","-c",code,str(path),*args]
    elif name=="adm":
        path=ROOT/"tools/adm"
        binary=path/("gc-adm.exe" if os.name=="nt" else "gc-adm")
        if not binary.is_file() or binary.is_symlink():
            print("Build the UCLI ADM module from reviewed source first; see tools/adm/README.md",file=sys.stderr)
            return 1
        command=[str(binary),*args]
    else:
        return 2
    try:
        return subprocess.run(command,check=False).returncode
    except OSError:
        print("UCLI module could not start",file=sys.stderr)
        return 1
