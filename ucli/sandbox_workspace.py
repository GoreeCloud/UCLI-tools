"""WorkspaceLab: explicitly pinned private text inputs, ephemeral file workflow."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from . import sandbox_lab as lab, resource_guard as guard, browser_guard as publication

NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\.txt\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
MAX_TOTAL = 256 * 1024
MAX_FILE = 256 * 1024
OPS = frozenset(("concat", "sort-lines", "unique-lines", "count-lines", "sha256"))

# Fixed source, no user executable, Python code, arbitrary flags or host paths.
WORKER = """import base64, hashlib, json, pathlib, subprocess, sys
job=json.load(sys.stdin)
root=pathlib.Path('/tmp/workspace')
root.mkdir(mode=0o700)
for name, encoded in job['files'].items():
    data=base64.b64decode(encoded,validate=True)
    with (root/name).open('xb') as f:
        f.write(data)
commands={'sort-lines':['/usr/bin/sort'],'unique-lines':['/usr/bin/uniq'],
          'count-lines':['/usr/bin/wc','-l'],'sha256':['/usr/bin/sha256sum']}
for step in job['steps']:
    names=step['inputs']
    data=b''.join((root/name).read_bytes() for name in names)
    if len(data)>262144:
        sys.exit(74)
    op=step['operation']
    if op!='concat':
        result=subprocess.run(commands[op],input=data,stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL,check=True,timeout=5)
        data=result.stdout
    if len(data)>262144:
        sys.exit(74)
    with (root/step['output']).open('xb') as f:
        f.write(data)
sys.stdout.buffer.write((root/job['result']).read_bytes())
"""


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _name(value):
    return isinstance(value, str) and NAME.fullmatch(value) is not None


def _pin(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def _root(path):
    p = Path(path)
    if not p.is_absolute() or p.resolve(strict=True) != p:
        raise ValueError("canonical absolute input directory required")
    info = p.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("owner-private input directory required")
    return p, info


def _load(root, plan_path, plan_sha256):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    p, before = _root(root)
    model = json.loads(lab._private_bytes(plan_path, plan_sha256), object_pairs_hook=lab._unique_pairs)
    if (not isinstance(model, dict) or set(model) != {"schema_version", "files", "steps", "result"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or not isinstance(model["files"], list) or not 1 <= len(model["files"]) <= 8
            or not isinstance(model["steps"], list) or not 1 <= len(model["steps"]) <= 16
            or not _name(model["result"])):
        raise ValueError("workspace schema")
    names = set()
    for item in model["files"]:
        if (not isinstance(item, dict) or set(item) != {"name", "sha256"}
                or not _name(item["name"]) or not _pin(item["sha256"]) or item["name"] in names):
            raise ValueError("workspace input")
        names.add(item["name"])
    for step in model["steps"]:
        if (not isinstance(step, dict) or set(step) != {"operation", "inputs", "output"}
                or not isinstance(step["operation"], str) or step["operation"] not in OPS
                or not isinstance(step["inputs"], list) or not 1 <= len(step["inputs"]) <= 8
                or any(not _name(n) or n not in names for n in step["inputs"])
                or len(set(step["inputs"])) != len(step["inputs"])
                or (step["operation"] != "concat" and len(step["inputs"]) != 1)
                or not _name(step["output"]) or step["output"] in names):
            raise ValueError("workspace step")
        names.add(step["output"])
    if model["result"] != model["steps"][-1]["output"]:
        raise ValueError("result must be final generated file")
    files = {}
    total = 0
    for item in model["files"]:
        data = lab._private_bytes(p / item["name"], item["sha256"])
        total += len(data)
        if total > MAX_TOTAL:
            raise ValueError("aggregate input limit")
        files[item["name"]] = base64.b64encode(data).decode("ascii")
    after = p.lstat()
    if lab._identity(before) != lab._identity(after) or p.resolve(strict=True) != p:
        raise ValueError("input directory changed")
    return {"files": files, "steps": model["steps"], "result": model["result"]}, total


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, resource_profile="resourceguard-v1",
                       host_workspace_mounted=False, persistent_session=False,
                       signature_verified=False, **fields)


def preview(root, plan_path, plan_sha256):
    kind = "sandbox-workspace-preview"
    try:
        job, total = _load(root, plan_path, plan_sha256)
        return _receipt(kind, "complete", plan_sha256=plan_sha256, input_count=len(job["files"]),
                        input_bytes=total, step_count=len(job["steps"]), executed=False)
    except (OSError, ValueError, RecursionError):
        return _receipt(kind, "unavailable-or-refused", executed=False)


def _execute(job, *, timeout=30):
    args = lab._base() + ["--remount-ro", "/", "--", "/usr/bin/python3", "-I", "-B", "-S", "-c", WORKER]
    status, raw = guard._run_isolated(args, json.dumps(job, ensure_ascii=True, separators=(",", ":")).encode("ascii"),
                                      timeout=timeout)
    if status == "complete":
        if len(raw) > MAX_FILE:
            return "output-limit", b""
        raw.decode("utf-8")
    return status, raw


def run(root, plan_path, plan_sha256):
    kind = "sandbox-workspace-run"
    try:
        job, total = _load(root, plan_path, plan_sha256)
        status, raw = _execute(job)
        if status != "complete":
            return _receipt(kind, status)
        return _receipt(kind, "complete", plan_sha256=plan_sha256, input_count=len(job["files"]),
                        input_bytes=total, steps_completed=len(job["steps"]),
                        result_sha256=_sha(raw), result_bytes=len(raw))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def export(root, plan_path, plan_sha256, result_sha256, output):
    kind = "sandbox-workspace-export"
    fd = None
    try:
        if not _pin(result_sha256):
            raise ValueError("invalid result pin")
        job, total = _load(root, plan_path, plan_sha256)
        fd, name = publication._destination(output, "txt")
        # Input and output directories must be distinct; original files never change.
        if os.path.samestat(os.fstat(fd), Path(root).stat()):
            raise ValueError("separate private output directory required")
        status, raw = _execute(job)
        if status != "complete":
            return _receipt(kind, status)
        if not hmac.compare_digest(_sha(raw), result_sha256):
            return _receipt(kind, "result-mismatch")
        status = publication._publish(fd, name, raw, parent=Path(output).parent)
        if status != "complete":
            return _receipt(kind, status)
        return _receipt(kind, "complete", plan_sha256=plan_sha256, result_sha256=result_sha256,
                        result_bytes=len(raw), steps_completed=len(job["steps"]))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")
    finally:
        if fd is not None:
            os.close(fd)
