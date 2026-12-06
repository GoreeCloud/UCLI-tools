"""Local-only Linux sandbox candidate using the system Bubblewrap backend.

Not a malware detonation environment: shared kernel, per-process limits,
no aggregate cgroup enforcement. Only reviewed commands may be submitted.
"""
import os
import re
import stat
import subprocess
import sys
import tempfile

BACKEND = "/usr/bin/bwrap"
OUTPUT_LIMIT = 65536
WALL_SECONDS = 10
TMP_BYTES = 16 * 1024 * 1024
PROFILE = "offline-ephemeral-v1"

def _backend_ready():
    if sys.platform != "linux" or os.geteuid() == 0:
        return False
    try:
        info = os.stat(BACKEND, follow_symlinks=False)
        return (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH |
                                         stat.S_ISUID | stat.S_ISGID)
                and os.access(BACKEND, os.X_OK))
    except OSError:
        return False

def _argv(command):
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
             "--tmpfs", "/tmp", "--chdir", "/tmp", "--remount-ro", "/",
             "/usr/bin/" + command[0], *command[1:]]
    return args

def _limits():
    import resource
    for key, limit in ((resource.RLIMIT_CORE, 0),
                       (resource.RLIMIT_CPU, 5),
                       (resource.RLIMIT_AS, 512 * 1024 * 1024),
                       (resource.RLIMIT_FSIZE, OUTPUT_LIMIT),
                       (resource.RLIMIT_NOFILE, 64),
                       (resource.RLIMIT_NPROC, 2048)):
        _, hard = resource.getrlimit(key)
        target = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        resource.setrlimit(key, (target, target))

def _execute(command):
    argv = _argv(command)
    if not _backend_ready():
        raise ValueError("sandbox unavailable: requires non-root Linux and trusted system Bubblewrap")
    # This entry point is a single-threaded local CLI. Do not invoke in a
    # threaded service: preexec_fn is not thread-safe.
    with tempfile.TemporaryFile(dir="/tmp") as out, tempfile.TemporaryFile(dir="/tmp") as err:
        try:
            proc = subprocess.Popen(argv, cwd="/", env={"PATH": "/usr/bin", "LANG": "C"},
                                    stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    close_fds=True, preexec_fn=_limits)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("sandbox startup failed; no unsandboxed fallback") from None
        timed_out = False
        try:
            proc.wait(timeout=WALL_SECONDS)
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.kill()
            proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        def capture(stream):
            stream.seek(0)
            data = stream.read(OUTPUT_LIMIT)
            return data.decode("utf-8", "replace"), len(data) == OUTPUT_LIMIT
        stdout, stdout_limit = capture(out)
        stderr, stderr_limit = capture(err)
        return {"profile": PROFILE, "exit_code": proc.returncode,
                "timed_out": timed_out, "stdout": stdout, "stderr": stderr,
                "output_limit_reached": stdout_limit or stderr_limit,
                "ok": proc.returncode == 0 and not timed_out
                      and not (stdout_limit or stderr_limit)}

_PROBE = """import os,socket
assert os.getcwd() == '/tmp'
assert not any(os.path.exists(p) for p in ('/home','/root','/etc','/run','/usr/local'))
assert set(n for _,n in socket.if_nameindex()) == {'lo'}
assert os.statvfs('/usr/bin').f_flag & os.ST_RDONLY
assert os.statvfs('/').f_flag & os.ST_RDONLY
assert set(os.environ) <= {'PATH','HOME','LANG','PWD','LC_CTYPE'}
with open('/tmp/probe','x') as f: f.write('synthetic')
print('ucli-sandbox-probe-v1')
"""

def status():
    result = {"profile": PROFILE, "backend": "bubblewrap", "available": False,
              "network_policy": "isolated", "host_workspace": False,
              "remote_execution": False, "scope": "reviewed-local-commands",
              "aggregate_limits": False, "hostile_code_qualified": False}
    if not _backend_ready():
        result["reason"] = "trusted system backend unavailable or root/unsupported host"
        return result
    try:
        probe = _execute(["python3", "-I", "-B", "-c", _PROBE])
        result["available"] = probe["ok"] and probe["stdout"] == "ucli-sandbox-probe-v1\n"
    except (OSError, ValueError):
        pass
    if not result["available"]:
        result["reason"] = "isolation probe failed; no fallback"
    return result

def run(command):
    # Validate first; never reflect the caller's argument values.
    _argv(command)
    if not status()["available"]:
        raise ValueError("sandbox isolation probe failed; execution denied")
    return _execute(command)
