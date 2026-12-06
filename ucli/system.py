"""Portable, local-only system inspection."""
import ipaddress
import os
import platform
import shutil
from pathlib import Path

def info():
    return {"os":platform.system(),"release":platform.release(),"architecture":platform.machine(),
            "logical_cpus":os.cpu_count(),"python":platform.python_version()}

def disk(path):
    u = shutil.disk_usage(path)
    return {"total_bytes":u.total,"used_bytes":u.used,"free_bytes":u.free}

def memory():
    if platform.system() != "Linux":
        raise ValueError("memory inspection currently supports Linux only")
    fields = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k,_,v = line.partition(":")
        if k in ("MemTotal","MemAvailable","SwapTotal","SwapFree"):
            fields[k+"_bytes"] = int(v.split()[0])*1024
    return fields

def packages():
    names = ("apt","dnf","pacman","zypper","apk","brew","winget","choco","scoop","pip","npm")
    return {"available":[n for n in names if shutil.which(n)],"executed":False}

def ip(value):
    a = ipaddress.ip_address(value)
    return {"address":str(a),"version":a.version,"private":a.is_private,
            "loopback":a.is_loopback,"global":a.is_global,"multicast":a.is_multicast}
