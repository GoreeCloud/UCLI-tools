"""Bounded, aggregate-only point-in-time lifecycle observation."""
import json
import re
import subprocess
import tempfile

UNIT_PATTERN = re.compile(r"ucli-sandbox-[0-9a-f]{32}\.service")
MAX_OUTPUT = 65536
MAX_UNITS = 128
STATES = {"active":"active","activating":"transitioning","deactivating":"transitioning",
          "reloading":"transitioning","refreshing":"transitioning","maintenance":"transitioning",
          "inactive":"inactive","failed":"failed"}

def _unique_pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError("duplicate lifecycle field")
        result[key] = value
    return result

def summarize(data):
    rows = json.loads(data,object_pairs_hook=_unique_pairs)
    if not isinstance(rows,list) or len(rows)>MAX_UNITS:
        raise ValueError("invalid lifecycle observation")
    counts = dict.fromkeys(("active","transitioning","inactive","failed"),0)
    seen = set()
    for row in rows:
        if not isinstance(row,dict):
            raise ValueError("invalid lifecycle observation")
        unit = row.get("unit")
        active = row.get("active")
        if (not isinstance(unit,str) or not UNIT_PATTERN.fullmatch(unit)
                or unit in seen or row.get("load")!="loaded"
                or not isinstance(active,str) or active not in STATES):
            raise ValueError("invalid lifecycle observation")
        seen.add(unit)
        counts[STATES[active]] += 1
    return counts

def observe(systemctl,env):
    # Never expose service descriptions, command lines, unit IDs or raw
    # manager output. No stop, reset, journal, probe, or payload execution.
    with tempfile.TemporaryFile(dir="/tmp") as out:
        r = subprocess.run([systemctl,"--user","list-units","ucli-sandbox-*.service",
                            "--all","--type=service","--no-pager","--output=json"],
                           env=env,stdin=subprocess.DEVNULL,stdout=out,
                           stderr=subprocess.DEVNULL,timeout=3)
        out.seek(0)
        data = out.read(MAX_OUTPUT+1)
        if r.returncode or len(data)>MAX_OUTPUT:
            raise ValueError("lifecycle observation unavailable")
        return summarize(data)
