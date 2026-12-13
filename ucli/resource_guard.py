"""ResourceGuard: opt-in transient owner-local cgroup-bounded SandboxLab.

Uses the existing user systemd manager, never installs or enables units.
A fixed pre-exec check refuses to start bwrap without effective controls.
Not an adversarial execution service or a claim about host kernel security.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import stat
import sys
import tempfile
import time
import uuid

from . import sandbox_lab as lab

RUN = Path("/usr/bin/systemd-run")
CTL = Path("/usr/bin/systemctl")
SETPRIV = Path("/usr/bin/setpriv")
MEMORY = 128 * 1024 * 1024
TASKS = 24
PROPERTIES = (
    "MemoryMax=128M", "MemorySwapMax=0", "TasksMax=24", "CPUQuota=50%",
    "RuntimeMaxSec=20s", "TimeoutStartSec=5s", "TimeoutStopSec=2s",
    "KillMode=control-group", "SendSIGKILL=yes", "NoNewPrivileges=yes",
    "LimitFSIZE=1048576", "LimitCORE=0", "LimitCPU=15", "LimitNOFILE=512",
    "UMask=0077",
)
BROWSER_PROPERTIES = (
    "MemoryMax=1024M", "MemorySwapMax=0", "TasksMax=256", "CPUQuota=200%",
    "RuntimeMaxSec=30s", "TimeoutStartSec=5s", "TimeoutStopSec=2s",
    "KillMode=control-group", "SendSIGKILL=yes", "NoNewPrivileges=yes",
    "LimitFSIZE=4194304", "LimitCORE=0", "LimitCPU=20", "LimitNOFILE=512",
    "UMask=0077",
)
BROWSER_OUTPUT = 4 * 1024 * 1024
# This program is fixed source, never read from an input file. It runs in
# the newly created cgroup before the existing isolated profile starts.
ADMISSION = """import os, pathlib, resource, sys
try:
    if not sys.flags.no_site or not sys.flags.isolated or "site" in sys.modules:
        raise ValueError()
    unit = sys.argv[1]
    memory, tasks, numerator, denominator, file_limit, cpu_limit = {
        'resourceguard-v1': (134217728, 24, 1, 2, 1048576, 15),
        'browserguard-v2': (1073741824, 256, 2, 1, 4194304, 20),
    }[sys.argv[2]]
    lines = pathlib.Path('/proc/self/cgroup').read_text().splitlines()
    groups = [line[3:] for line in lines if line.startswith('0::')]
    if len(groups) != 1:
        raise ValueError()
    rel = pathlib.PurePosixPath(groups[0])
    if not rel.is_absolute() or '..' in rel.parts or rel.name != unit:
        raise ValueError()
    root = pathlib.Path('/sys/fs/cgroup').joinpath(*rel.parts[1:])
    def number(name):
        return int((root / name).read_text().strip())
    quota, period = map(int, (root / 'cpu.max').read_text().split())
    if (not 0 < number('memory.max') <= memory or number('memory.swap.max') != 0
        or not 0 < number('pids.max') <= tasks or not 0 < quota * denominator <= period * numerator):
        raise ValueError()
    status = dict(line.split(':', 1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
    if (os.getuid() == 0 or status['NoNewPrivs'].strip() != '1'
        or any(int(status[key].strip(),16) for key in ('CapEff','CapPrm','CapInh','CapAmb'))
        or int(status['Umask'].strip(),8) != 0o077):
        raise ValueError()
    for kind, maximum in ((resource.RLIMIT_FSIZE, file_limit), (resource.RLIMIT_CPU, cpu_limit),
                          (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NOFILE, 512)):
        soft, hard = resource.getrlimit(kind)
        if not 0 <= soft <= hard <= maximum:
            raise ValueError()
except (OSError, ValueError, KeyError):
    sys.exit(71)
os.execve(sys.argv[3], sys.argv[3:], {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
"""


def _environment():
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    lab._trusted_binary(RUN, 0)
    lab._trusted_binary(CTL, 0)
    lab._trusted_binary(SETPRIV, 0)
    path = Path("/run/user") / str(os.getuid())
    # Do not search arbitrary session sockets or inherit an alternate bus.
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("private user runtime directory required")
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
            "XDG_RUNTIME_DIR": str(path)}


def _command(unit, args, *, profile="resourceguard-v1"):
    if not re.fullmatch(r"ucli-resource-[0-9a-f]{32}\.service", unit):
        raise ValueError("invalid transient unit")
    cmd = [str(RUN), "--user", "--quiet", "--wait", "--pipe", "--collect",
           "--service-type=exec", "--unit=" + unit, "--expand-environment=no"]
    properties = {"resourceguard-v1": PROPERTIES, "browserguard-v2": BROWSER_PROPERTIES}.get(profile)
    if properties is None:
        raise ValueError("unknown resource profile")
    for setting in properties:
        cmd += ["--property=" + setting]
    return cmd + ["--", "/usr/bin/env", "-i", str(SETPRIV),
                  "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--",
                  "/usr/bin/python3", "-I", "-B", "-S",
                  "-c", ADMISSION, unit, profile, *args]


def _gone(unit, env, *, require_absent=False):
    # Readback only. No reliance on systemd-run's exit code as proof of cleanup.
    result = subprocess.run([str(CTL), "--user", "show", unit,
                             "-p", "LoadState", "-p", "ActiveState",
                             "-p", "ControlGroup", "-p", "MainPID", "-p", "ControlPID"],
                            stdin=subprocess.DEVNULL, capture_output=True, env=env,
                            cwd="/", timeout=3, check=False)
    if result.returncode != 0:
        return False
    keys = {"LoadState", "ActiveState", "ControlGroup", "MainPID", "ControlPID"}
    values = {}
    for line in result.stdout.decode("utf-8").splitlines():
        key, separator, value = line.partition("=")
        if not separator or key not in keys or key in values:
            return False
        values[key] = value
    if (set(values) != keys or values["ActiveState"] != "inactive"
            or values["ControlGroup"] != "" or values["MainPID"] != "0"
            or values["ControlPID"] != "0"):
        return False
    return values["LoadState"] == "not-found" or (
        not require_absent and values["LoadState"] == "loaded")


def _cleanup(unit, env):
    try:
        if _gone(unit, env):
            return True
        # Only the uniquely named unit created by this invocation.
        subprocess.run([str(CTL), "--user", "stop", unit], stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env,
                       cwd="/", timeout=5, check=False)
        return _gone(unit, env)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _run(data, stage=None, timeout=30):
    if stage is None:
        operation = ("/usr/bin/python3", "-I", "-B", "-S", "-")
    elif stage in lab.OPERATIONS:
        operation = lab.OPERATIONS[stage]
    else:
        raise ValueError("unsupported guarded stage")
    if not 0 < timeout <= 30:
        raise ValueError("invalid execution deadline")
    args = lab._base() + ["--remount-ro", "/", "--", *operation]
    return _run_isolated(args, data, timeout=timeout)


def _run_isolated(args, data, *, timeout, profile="resourceguard-v1"):
    """Internal fixed-profile runner; callers build admitted command arguments."""
    if profile not in ("resourceguard-v1", "browserguard-v2"):
        raise ValueError("unknown profile")
    if not 0 < timeout <= (40 if profile == "browserguard-v2" else 30):
        raise ValueError("invalid execution deadline")
    output_limit = BROWSER_OUTPUT if profile == "browserguard-v2" else lab.MAX_OUTPUT
    env = _environment()
    unit = "ucli-resource-" + uuid.uuid4().hex + ".service"
    command = _command(unit, args, profile=profile)
    if not _gone(unit, env, require_absent=True):
        return "unit-admission-failed", b""
    status, raw = "engine-failed", b""
    with tempfile.TemporaryFile() as stdin, tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        stdin.write(data)
        stdin.seek(0)
        try:
            p = subprocess.run(command, stdin=stdin, stdout=stdout, stderr=stderr,
                               cwd="/", env=env, close_fds=True, start_new_session=True,
                               timeout=timeout, check=False, preexec_fn=lab._limits)
            if p.returncode == 71:
                # The payload can also return 71; this is a refusal, not
                # proof that the pre-exec admission program was the source.
                status = "resource-admission-or-engine-refused"
            elif p.returncode == 0:
                status = "complete"
        except subprocess.TimeoutExpired:
            status = "timeout"
        except OSError:
            status = "unavailable-or-refused"
        finally:
            cleaned = _cleanup(unit, env)
        if not cleaned:
            return "cleanup-unconfirmed", b""
        # Inspect settled output only after successful cleanup. An output
        # limit remains a refusal even if the process exited successfully.
        if max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size) >= output_limit:
            return "output-limit", b""
        if status == "complete":
            stdout.seek(0)
            raw = stdout.read(output_limit + 1)
            if len(raw) >= output_limit:
                return "output-limit", b""
        return status, raw if status == "complete" else b""


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, resource_profile="resourceguard-v1",
                       memory_max_bytes=MEMORY, swap_max_bytes=0, tasks_max=TASKS,
                       cpu_quota_percent=50, resource_admission_verified=status == "complete",
                       **fields)


def probe():
    kind = "sandbox-resource-guard-probe"
    try:
        status, raw = _run(lab.PROBE)
        if status == "complete" and raw != b"ucli-isolation-probe-v1\n":
            status = "unexpected-result"
        return _receipt(kind, status)
    except lab.RuntimeVersionRefused:
        return _receipt(kind, "runtime-version-refused", minimum_bubblewrap_version="0.12.0")
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def python_reviewed(path, expected_sha256):
    kind = "sandbox-resource-guard-python"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        data = lab._private_bytes(path, expected_sha256)
        status, raw = _run(data)
        if status != "complete":
            return _receipt(kind, status)
        return _receipt(kind, status, input_sha256=expected_sha256,
                        stdout_sha256=hashlib.sha256(raw).hexdigest(),
                        stdout=raw.decode("utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def pipeline_run(path, expected_sha256):
    kind = "sandbox-resource-guard-pipeline"
    completed = 0
    try:
        data, stages = lab._load_plan(path, expected_sha256)
        deadline = time.monotonic() + lab.DEADLINE
        for stage in stages:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return _receipt(kind, "timeout", stages_completed=completed)
            status, data = _run(data, stage=stage, timeout=remaining)
            if status != "complete":
                return _receipt(kind, status, stages_completed=completed)
            completed += 1
            if time.monotonic() >= deadline:
                return _receipt(kind, "timeout", stages_completed=completed)
        return _receipt(kind, "complete", plan_sha256=expected_sha256,
                        stages_completed=completed, stdout_sha256=hashlib.sha256(data).hexdigest(),
                        stdout=data.decode("utf-8"))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused", stages_completed=completed)
