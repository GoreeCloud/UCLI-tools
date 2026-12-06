"""Bounded fixed-command activation probe for reviewed owner-local releases."""
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from . import selection

MAX_OUTPUT = 1024 * 1024
# No caller-supplied commands, code, shell, environment or executable path.
COMMANDS = (("--version",), ("documentor", "--version"), ("documentor", "formats"),
            ("adm", "version"), ("capability", "list"))
BOOT = ("import resource,runpy,sys;"
        "lim=resource.getrlimit(resource.RLIMIT_FSIZE); cap=min([1048576]+[x for x in lim if x>=0]);resource.setrlimit(resource.RLIMIT_FSIZE,(cap,cap));"
        "resource.setrlimit(resource.RLIMIT_CORE,(0,0));"
        "sys.path.insert(0,sys.argv.pop(1));"
        "runpy.run_module('ucli',run_name='__main__')")

def _modes(slot):
    # Trusted quiescent tree; the manifest check rejects links/special entries.
    for parent, dirs, names in os.walk(slot, followlinks=False):
        for name in dirs + names:
            p = Path(parent) / name
            s = p.lstat()
            if not selection._private(s, name in dirs):
                raise ValueError("release entry is not owner-private")
    adm = slot / "tools/adm/gc-adm"
    if not adm.stat().st_mode & stat.S_IXUSR:
        raise ValueError("ADM executable permission missing")

def _command(slot, work, args):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work), "XDG_CONFIG_HOME": str(work),
           "XDG_CACHE_HOME": str(work), "XDG_DATA_HOME": str(work), "LC_ALL": "C.UTF-8",
           "TMPDIR": str(work)}
    with tempfile.TemporaryFile(dir=work) as out, tempfile.TemporaryFile(dir=work) as err:
        p = subprocess.Popen([sys.executable, "-I", "-B", "-c", BOOT, str(slot), *args],
                             cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out,
                             stderr=err, start_new_session=True)
        try:
            rc = p.wait(timeout=15)
        except BaseException as exc:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            if isinstance(exc, subprocess.TimeoutExpired):
                raise ValueError("fixed release probe timed out") from None
            raise
        if rc != 0 or out.tell() > MAX_OUTPUT or err.tell() > MAX_OUTPUT:
            raise ValueError("fixed release probe failed")
        out.seek(0)
        return out.read(MAX_OUTPUT + 1)

def _probe(root, ref, catalog_sha256):
    if not selection._hex(catalog_sha256, 64):
        raise ValueError("expected catalog SHA-256 required")
    slot = root / "releases" / ref["slot"]
    _modes(slot)
    with tempfile.TemporaryDirectory(prefix=".probe-", dir=root) as work:
        outputs = [_command(slot, Path(work), args) for args in COMMANDS]
    versions = [outputs[i].decode("ascii").strip() for i in (0, 1, 3)]
    if any(not re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,79}", v) for v in versions):
        raise ValueError("invalid release version output")
    if not outputs[2].strip():
        raise ValueError("empty Documentor format output")
    actual = hashlib.sha256(outputs[4]).hexdigest()
    if actual != catalog_sha256:
        raise ValueError("release catalog mismatch")
    catalog = json.loads(outputs[4])
    if catalog.get("ucli_version") != versions[0] or not isinstance(catalog.get("capabilities"), list):
        raise ValueError("invalid release catalog")
    return {"core": versions[0], "documentor": versions[1], "adm": versions[2],
            "catalog_sha256": actual, "fixed_checks": len(COMMANDS)}

def _activate(workspace, slot, approval, approval_sha256, expected_state, catalog_sha256, apply, rollback):
    if not selection._hex(catalog_sha256, 64):
        raise ValueError("expected catalog SHA-256 required")
    def before_commit(root, ref):
        return _probe(root, ref, catalog_sha256)
    result = selection._change(workspace, slot, approval, approval_sha256, expected_state,
                               apply, rollback, before_commit=before_commit)
    return result

def activate(workspace, slot, approval, approval_sha256, expected_state, catalog_sha256, apply=False):
    return _activate(workspace, slot, approval, approval_sha256, expected_state, catalog_sha256, apply, False)

def recover(workspace, slot, approval, approval_sha256, expected_state, catalog_sha256, apply=False):
    return _activate(workspace, slot, approval, approval_sha256, expected_state, catalog_sha256, apply, True)

def launch_check(workspace, approval, expected_state, catalog_sha256):
    """Execute fixed smoke checks through the selected release; never arbitrary argv."""
    with selection._locked(workspace) as (root, fd):
        obj, digest = selection._read(fd)
        if obj is None or digest != expected_state:
            raise ValueError("stale or absent selection; inspect state")
        ref = obj["active"]
        selection._verify_slot(root, ref, approval)
        health = _probe(root, ref, catalog_sha256)
        selection._verify_slot(root, ref, approval)
        return {"kind": "ucli-fleet-launch-check", "state_sha256": digest,
                "health": health, "launcher_changed": False, "remote_execution_allowed": False}
