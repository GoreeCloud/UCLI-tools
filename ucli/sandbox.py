"""Local-only Linux sandbox candidate using the system Bubblewrap backend.

Not a malware detonation environment: shared kernel and trusted system runtime.
Only reviewed commands may be submitted.
"""
import os
import re
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from . import sandbox_workspace, sandbox_wheel, sandbox_export, sandbox_lifecycle, sandbox_build

BACKEND = "/usr/bin/bwrap"
OUTPUT_LIMIT = 65536
WALL_SECONDS = 10
TMP_BYTES = 16 * 1024 * 1024
PROFILE = "offline-ephemeral-v3"
SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"

def _trusted(path):
    if sys.platform != "linux" or os.geteuid() == 0:
        return False
    try:
        info = os.stat(path, follow_symlinks=False)
        return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH |
                                         stat.S_ISUID | stat.S_ISGID)
                and os.access(path, os.X_OK))
    except OSError:
        return False

def _backend_version_admitted():
    """Conservative upstream minimum; no implicit distro backport exception."""
    if not _trusted(BACKEND):
        return False
    try:
        # The root-owned executable is already admitted for this fixed
        # read-only version query. No shell, inherited environment or input.
        result = subprocess.run([BACKEND, "--version"], cwd="/",
                                env={"PATH": "/usr/bin", "LANG": "C"},
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=2)
        if result.returncode or len(result.stdout) > 128:
            return False
        match = re.fullmatch(rb"bubblewrap ([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\n", result.stdout)
        return bool(match and tuple(map(int, match.groups())) >= (0, 12, 0))
    except (OSError, subprocess.SubprocessError):
        return False

def _backend_ready():
    if sys.platform != "linux":
        return False
    return (all(_trusted(p) for p in (BACKEND, SYSTEMD_RUN, SYSTEMCTL)) and
            os.path.exists("/sys/fs/cgroup/cgroup.controllers") and
            os.path.exists("/run/user/%d/bus" % os.getuid()))

# Runs inside the transient service BEFORE invoking the sandbox. Never runs
# caller-supplied code on the host. Refuse if any requested controller is absent
# or the effective leaf limit is weaker than the fixed policy.
_GUARD = """import os,sys,pathlib,ctypes,errno
try:
    line = next(x for x in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if x.startswith('0::/'))
    uid = os.getuid()
    expected = '0::/user.slice/user-%d.slice/user@%d.service/app.slice/%s' % (uid,uid,sys.argv[1])
    if line != expected:
        raise ValueError()
    path = pathlib.Path('/sys/fs/cgroup') / line[4:]
    def limit(name):
        return int((path/name).read_text().strip())
    quota,period = map(int,(path/'cpu.max').read_text().split())
    if not (0 < limit('memory.max') <= 134217728 and limit('memory.swap.max') == 0
            and 0 < limit('pids.max') <= 32 and 0 < quota*2 <= period):
        raise ValueError()
    status = pathlib.Path('/proc/self/status').read_text()
    if 'NoNewPrivs:\t1' not in status or 'Seccomp:\t2' not in status:
        raise ValueError()
    # A normally harmless personality query must be denied by the filter.
    libc = ctypes.CDLL(None, use_errno=True)
    ctypes.set_errno(0)
    if libc.personality(0xffffffff) != -1 or ctypes.get_errno() != errno.EACCES:
        raise ValueError()
except (OSError, ValueError, StopIteration):
    sys.exit('sandbox cgroup or syscall policy verification failed')
os.execv(sys.argv[2],sys.argv[2:])
"""

_PROPERTIES = (
    "MemoryMax=128M", "MemorySwapMax=0", "TasksMax=32", "CPUQuota=50%",
    "RuntimeMaxSec=12s", "TimeoutStartSec=5s", "TimeoutStopSec=1s",
    "KillMode=control-group", "SendSIGKILL=yes", "OOMPolicy=kill",
    "NoNewPrivileges=yes", "LimitCORE=0", "LimitCPU=5",
    "LimitAS=512M", "LimitFSIZE=65536", "LimitNOFILE=64",
    "SystemCallArchitectures=native", "SystemCallErrorNumber=EACCES",
    "SystemCallFilter=~@debug @raw-io @reboot @swap @module @clock @obsolete bpf userfaultfd keyctl add_key request_key personality",
)

def _manager_env():
    runtime = "/run/user/%d" % os.getuid()
    return {"PATH": "/usr/bin", "LANG": "C", "XDG_RUNTIME_DIR": runtime,
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=" + runtime + "/bus"}

def _service_argv(unit, argv):
    return [SYSTEMD_RUN, "--user", "--wait", "--pipe", "--quiet", "--collect",
            "--expand-environment=no", "--service-type=exec",
            "--working-directory=/", "--slice=app.slice", "--unit="+unit,
            *["--property="+p for p in _PROPERTIES],
            "--", "/usr/bin/python3", "-I", "-B", "-c", _GUARD, unit, *argv]

def _cgroup_path(unit):
    if not re.fullmatch(r"ucli-sandbox-[0-9a-f]{32}\.service",unit):
        raise ValueError("invalid sandbox unit identity")
    uid = os.getuid()
    return Path("/sys/fs/cgroup/user.slice/user-%d.slice/user@%d.service/app.slice" % (uid,uid))/unit

def _cgroup_drained(unit):
    # The fixed service guard independently verifies this exact kernel path
    # before any reviewed payload runs. The UUID is never caller supplied.
    try:
        path = _cgroup_path(unit)
        try:
            rows = (path/"cgroup.events").read_text().splitlines()
        except FileNotFoundError:
            # A missing events file alone is not proof of a removed cgroup.
            try:
                path.stat()
            except FileNotFoundError:
                return True
            return False
        return [row for row in rows if row.startswith("populated ")] == ["populated 0"]
    except (OSError,ValueError):
        return False

def _stop(unit):
    if not re.fullmatch(r"ucli-sandbox-[0-9a-f]{32}\.service",unit):
        return False
    try:
        r = subprocess.run([SYSTEMCTL,"--user","stop",unit], env=_manager_env(),
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=4)
        # Independently read state after the synchronous stop request. A
        # collected transient service may no longer exist.
        r = subprocess.run([SYSTEMCTL,"--user","show","--property=ActiveState",
                            "--property=LoadState",unit],env=_manager_env(),stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=2)
        values = set(r.stdout.splitlines())
        return r.returncode == 0 and (b"LoadState=not-found" in values or
                                       b"ActiveState=inactive" in values) and _cgroup_drained(unit)
    except (OSError,subprocess.SubprocessError):
        return False

_WORKSPACE_GUARD = """import os,sys
if os.getcwd() != '/workspace' or not os.statvfs('/workspace').f_flag & os.ST_RDONLY:
    sys.exit('sandbox workspace policy verification failed')
os.execv(sys.argv[1],sys.argv[1:])
"""

def _argv(command, snapshot_path=None):
    if command and command[0] == "--":
        command = command[1:]
    if not command or len(command) > 64:
        raise ValueError("provide 1 to 64 command arguments after --")
    if not all(isinstance(a, str) and "\x00" not in a for a in command):
        raise ValueError("invalid command arguments")
    if sum(len(os.fsencode(a)) for a in command) > 16384:
        raise ValueError("command arguments exceed limit")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", command[0]):
        raise ValueError("use a system command basename, not a host path")
    args = [BACKEND, "--unshare-all", "--unshare-user", "--disable-userns",
            "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "PATH", "/usr/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C",
            "--ro-bind", "/usr/bin", "/usr/bin",
            "--ro-bind", "/usr/lib", "/usr/lib",
            "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib"]
    if os.path.isdir("/usr/lib64"):
        args += ["--ro-bind", "/usr/lib64", "/usr/lib64",
                 "--symlink", "usr/lib64", "/lib64"]
    args += ["--proc", "/proc", "--dev", "/dev", "--size", str(TMP_BYTES),
             "--tmpfs", "/tmp"]
    if snapshot_path is not None:
        if not re.fullmatch(r"/tmp/ucli-sandbox-input-[A-Za-z0-9_]+/input",snapshot_path):
            raise ValueError("invalid internal workspace snapshot")
        args += ["--ro-bind", snapshot_path, "/workspace", "--chdir", "/workspace",
                 "--remount-ro", "/", "/usr/bin/python3", "-I", "-B", "-c",
                 _WORKSPACE_GUARD]
    else:
        args += ["--chdir", "/tmp", "--remount-ro", "/"]
    args += ["/usr/bin/" + command[0], *command[1:]]
    return args

def _execute(command, snapshot_path=None, raw_stdout=False):
    argv = _argv(command, snapshot_path)
    if not _backend_ready():
        raise ValueError("sandbox unavailable: trusted system backend and user cgroup manager required")
    if not _backend_version_admitted():
        raise ValueError("sandbox backend security version not admitted; requires Bubblewrap 0.12.0 or newer")
    unit = "ucli-sandbox-" + uuid.uuid4().hex + ".service"
    with tempfile.TemporaryFile(dir="/tmp") as out, tempfile.TemporaryFile(dir="/tmp") as err:
        try:
            proc = subprocess.Popen(_service_argv(unit, argv), cwd="/",
                                    env=_manager_env(), stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, close_fds=True)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("sandbox startup failed; no unsandboxed fallback") from None
        timed_out = False
        cleanup_confirmed = False
        try:
            proc.wait(timeout=WALL_SECONDS)
        except subprocess.TimeoutExpired:
            timed_out = True
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            cleanup_confirmed = _stop(unit)
        def capture(stream):
            stream.seek(0)
            data = stream.read(OUTPUT_LIMIT)
            return data, len(data) == OUTPUT_LIMIT
        stdout, stdout_limit = capture(out)
        stderr, stderr_limit = capture(err)
        return {"profile": PROFILE, "exit_code": proc.returncode,
                "timed_out": timed_out, "cleanup_confirmed": cleanup_confirmed,
                "stdout": stdout if raw_stdout else stdout.decode("utf-8", "replace"),
                "stderr": stderr.decode("utf-8", "replace"),
                "output_limit_reached": stdout_limit or stderr_limit,
                "ok": proc.returncode == 0 and not timed_out
                      and cleanup_confirmed and not (stdout_limit or stderr_limit)}

_PROBE = """import os,socket,ctypes,errno
assert os.getcwd() == '/tmp'
assert not any(os.path.exists(p) for p in ('/home','/root','/etc','/run','/usr/local'))
assert set(n for _,n in socket.if_nameindex()) == {'lo'}
assert os.statvfs('/usr/bin').f_flag & os.ST_RDONLY
assert os.statvfs('/').f_flag & os.ST_RDONLY
assert set(os.environ) <= {'PATH','HOME','LANG','PWD','LC_CTYPE'}
assert 'Seccomp:\t2' in open('/proc/self/status').read()
libc = ctypes.CDLL(None, use_errno=True)
ctypes.set_errno(0)
assert libc.personality(0xffffffff) == -1 and ctypes.get_errno() == errno.EACCES
with open('/tmp/probe','x') as f: f.write('synthetic')
print('ucli-sandbox-probe-v3')
"""

def status():
    result = {"profile": PROFILE, "backend": "bubblewrap", "available": False,
              "network_policy": "isolated", "host_workspace": False,
              "remote_execution": False, "scope": "reviewed-local-commands",
              "aggregate_limits": False, "syscall_filter_verified": False, "hostile_code_qualified": False}
    if not _backend_ready():
        result["reason"] = "trusted system backend or user cgroup manager unavailable"
        return result
    if not _backend_version_admitted():
        result["reason"] = "backend security version not admitted; requires Bubblewrap 0.12.0 or newer"
        return result
    try:
        probe = _execute(["python3", "-I", "-B", "-c", _PROBE])
        result["available"] = probe["ok"] and probe["stdout"] == "ucli-sandbox-probe-v3\n"
    except (OSError, ValueError):
        pass
    result["aggregate_limits"] = result["available"]
    result["syscall_filter_verified"] = result["available"]
    if not result["available"]:
        result["reason"] = "isolation probe failed; no fallback"
    return result

def run(command):
    # Validate first; never reflect the caller's argument values.
    _argv(command)
    if not status()["available"]:
        raise ValueError("sandbox isolation probe failed; execution denied")
    return _execute(command)


def workspace(root, command):
    """Run against a disposable copy; never mount the caller's live tree."""
    return _workspace(root, command)

def _workspace(root, command, raw_stdout=False):
    _argv(command)
    if not status()["available"]:
        raise ValueError("sandbox isolation probe failed; execution denied")
    with sandbox_workspace.snapshot(root) as (path, counts):
        result = _execute(command, path, raw_stdout=raw_stdout)
        result["workspace"] = {"mode": "read-only-copy", **counts}
    return result


# Fixed development workloads. No build hooks, installers, network or
# caller-selected runner/options. Compilation never imports source modules.
_PYTHON_CHECK = """import pathlib,sys
root = pathlib.Path('/workspace')
files = sorted(root.rglob('*.py'))
if not files:
    sys.exit('no Python source files in curated workspace')
for path in files:
    compile(path.read_bytes(), str(path.relative_to(root)), 'exec', dont_inherit=True)
print('Python syntax checked: %d files' % len(files))
"""

_PYTHON_TEST = _PYTHON_CHECK + """
import unittest
tests = root / 'tests'
if not tests.is_dir():
    sys.exit('curated workspace requires a tests directory')
# Explicitly admit only reviewed copied workspace code to the isolated
# interpreter; -I/-S exclude ambient paths and distribution site hooks.
sys.path.insert(0, str(root))
suite = unittest.defaultTestLoader.discover(str(tests), pattern='test_*.py')
if suite.countTestCases() == 0:
    sys.exit('no unit tests discovered')
result = unittest.TextTestRunner(verbosity=1).run(suite)
if not result.wasSuccessful() or result.testsRun == len(result.skipped):
    sys.exit(1)
"""

def _python_profile(root, name, payload):
    result = workspace(root, ["python3", "-I", "-B", "-S", "-c", payload])
    result["development_profile"] = name
    return result

def python_check(root):
    return _python_profile(root, "python-syntax-v1", _PYTHON_CHECK)

def python_test(root):
    return _python_profile(root, "python-unittest-v1", _PYTHON_TEST)


def wheel_check(root):
    """Inspect a single reviewed pure-Python wheel without importing or installing."""
    return _python_profile(root, "python-wheel-integrity-v1", sandbox_wheel.WHEEL_CHECK)


def export(root, destination, command, apply=False):
    """Explicit local stdout byte export; no destination mount or overwrite."""
    return _export(root,destination,command,apply)

def _export(root,destination,command,apply,wheel=False):
    _argv(command)
    # Validate source root syntax/ownership without copying or executing.
    fd = None
    try:
        fd = sandbox_workspace._open_root(root)
    except OSError:
        raise ValueError("private source unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)
    with sandbox_export.destination(root,destination,wheel=wheel) as (fd,name):
        if not apply:
            return {"ok":True,"created":False,"mode":"preview","byte_limit":OUTPUT_LIMIT-1}
        result = _workspace(root,command,raw_stdout=True)
        if not result["ok"]:
            return {"ok":False,"created":False,"reason":"sandbox execution or cleanup failed"}
        if not result["stdout"]:
            return {"ok":False,"created":False,"reason":"empty artifact"}
        return {"ok":True,**sandbox_export.publish(fd,name,result["stdout"])}


def monitor():
    """One-shot local lifecycle counts, never a health probe or repair."""
    result = {"kind":"sandbox-lifecycle-snapshot-v1","observed":False,
              "ok":False,"scope":"local-aggregate-only","automatic_repair":False}
    if not _backend_ready():
        return {**result,"reason":"sandbox manager unavailable"}
    try:
        counts = sandbox_lifecycle.observe(SYSTEMCTL,_manager_env())
    except (OSError,ValueError,subprocess.SubprocessError):
        return {**result,"reason":"lifecycle observation unavailable or invalid"}
    return {**result,"observed":True,"ok":counts["failed"]==0,
            "counts":counts,"idle":sum(counts.values())==0}


def wheel_build(root,destination,apply=False):
    """Build a tiny reviewed flat-module wheel without build hooks."""
    if not isinstance(destination,str):
        raise ValueError("invalid wheel destination")
    name=destination.rsplit("/",1)[-1]
    result=_export(root,destination,["python3","-I","-B","-S","-c",
                   sandbox_build.WHEEL_BUILD,name],apply,wheel=True)
    return {**result,"development_profile":"python-wheel-build-v1"}
