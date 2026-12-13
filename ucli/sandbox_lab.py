"""SandboxLab: owner-local offline execution development boundary.

Not a hostile-code security boundary, multi-tenant runner or remote grant.
Only reviewed scripts and HTML, on a trusted Linux host/runtime.
"""
import hashlib
import json
import hmac
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

BWRAP = Path("/usr/bin/bwrap")
MIN_BWRAP_VERSION = (0, 12, 0)
MAX_INPUT = 128 * 1024
MAX_OUTPUT = 1024 * 1024
DEADLINE = 20
FIXTURE = b"""<!doctype html><title>UCLI browser fixture</title>
<p id="result">pending</p><script>
document.getElementById('result').textContent = 'ucli-render-verified';
</script>"""
PROBE = b"""import os, pathlib, socket, sys
assert sys.flags.no_site == 1 and sys.flags.isolated == 1
assert "site" not in sys.modules
assert not pathlib.Path('/home').exists()
assert not pathlib.Path('/run/user').exists()
assert os.environ.get('HOME') == '/tmp/home'
assert 'UCLI_SENTINEL' not in os.environ
assert not pathlib.Path('/sys').exists()
assert socket.if_nameindex() == [(1, 'lo')]
status = dict(line.split(':', 1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert int(status['CapEff'].strip(), 16) == 0
p = pathlib.Path('/tmp/probe')
p.write_text('ok')
assert p.read_text() == 'ok'
try:
    pathlib.Path('/usr/ucli-sandbox-probe').touch()
except OSError:
    pass
else:
    raise AssertionError('runtime is writable')
print('ucli-isolation-probe-v1')
"""


def receipt(kind, status, **fields):
    return dict(schema_version=1, kind=kind, status=status,
                ok=status == "complete", network_enabled=False,
                remote_execution_allowed=False, production_authorized=False,
                hostile_workload_qualified=False, **fields)


def _private_bytes(path, expected, *, binary=False):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("lowercase SHA-256 required")
    observed = Path(path).lstat()
    if not stat.S_ISREG(observed.st_mode):
        raise ValueError("private regular input required")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        before = os.fstat(f.fileno())
        if _identity(before) != _identity(observed):
            raise ValueError("input changed")
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or before.st_size > MAX_INPUT):
            raise ValueError("private bounded input required")
        data = f.read(MAX_INPUT + 1)
        after = os.fstat(f.fileno())
        if (len(data) != before.st_size or len(data) > MAX_INPUT
                or _identity(before) != _identity(after)
                or _identity(Path(path).lstat()) != _identity(after)
                or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected)):
            raise ValueError("input changed or digest mismatch")
    if not binary:
        data.decode("utf-8")
    return data


def _trusted_binary(path, owner):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner
            or info.st_mode & 0o6022 or not info.st_mode & 0o100):
        raise ValueError("runtime binary not admitted")


class RuntimeVersionRefused(ValueError):
    """Unsupported or unverified engine version; no payload dispatch."""


def _require_bwrap():
    """Fixed runtime minimum, not a signature or full provenance check."""
    if sys.platform != "linux" or os.getuid() == 0:
        raise RuntimeVersionRefused("non-root Linux required")
    try:
        _trusted_binary(BWRAP, 0)
        for parent in BWRAP.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("runtime ancestry")
        before = _identity(BWRAP.lstat())
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            result = subprocess.run([str(BWRAP), "--version"], stdin=subprocess.DEVNULL,
                                    stdout=stdout, stderr=stderr, cwd="/",
                                    env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C"},
                                    close_fds=True, timeout=3, check=False, preexec_fn=_limits)
            stdout.seek(0)
            stderr.seek(0)
            raw = stdout.read(65)
            if result.returncode or stderr.read(1) or len(raw) > 64:
                raise ValueError("runtime version query")
        match = re.fullmatch(rb"bubblewrap (0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\n", raw)
        if not match or tuple(map(int, match.groups())) < MIN_BWRAP_VERSION:
            raise ValueError("runtime below minimum or unknown version")
        _trusted_binary(BWRAP, 0)
        if _identity(BWRAP.lstat()) != before:
            raise ValueError("runtime changed")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise RuntimeVersionRefused("runtime version not admitted") from exc


def _base(browser=False):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    _require_bwrap()
    # This development profile supports merged-/usr Linux only.
    for name, target in (("/bin", "usr/bin"), ("/lib", "usr/lib"), ("/lib64", "usr/lib64")):
        if os.readlink(name) != target:
            raise ValueError("unsupported runtime layout")
    args = [str(BWRAP), "--unshare-user", "--unshare-pid", "--unshare-net",
            "--unshare-ipc", "--unshare-uts", "--unshare-cgroup",
            "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", "/tmp/home", "--setenv", "LANG", "C.UTF-8",
            "--setenv", "XDG_RUNTIME_DIR", "/tmp/runtime",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--size", "67108864",
            "--tmpfs", "/tmp", "--perms", "0700", "--dir", "/tmp/home",
            "--perms", "0700", "--dir", "/tmp/runtime", "--chdir", "/tmp"]
    if not browser:
        args += ["--disable-userns"]
    return args


def _limits():
    # Called only by the synchronous, single-threaded Linux CLI child.
    import resource
    os.umask(0o077)
    for kind, maximum in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 15),
                          (resource.RLIMIT_FSIZE, 16 * MAX_OUTPUT),
                          (resource.RLIMIT_NOFILE, 512)):
        _, hard = resource.getrlimit(kind)
        maximum = min(maximum, hard) if hard != resource.RLIM_INFINITY else maximum
        resource.setrlimit(kind, (maximum, maximum))


def _execute(args, data, timeout=None):
    # No host workspace mount; only bounded stdin and private output files.
    # bwrap's PID namespace/reaper and die-with-parent are required.
    # Per-process limits are not aggregate memory/PID/cgroup enforcement.
    with tempfile.TemporaryFile() as stdin, tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        stdin.write(data)
        stdin.seek(0)
        try:
            p = subprocess.run(args, stdin=stdin, stdout=stdout, stderr=stderr,
                               cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                               close_fds=True, start_new_session=True,
                               timeout=DEADLINE if timeout is None else timeout, check=False, preexec_fn=_limits)
        except subprocess.TimeoutExpired:
            return "timeout", b""
        if max(os.fstat(stdout.fileno()).st_size, os.fstat(stderr.fileno()).st_size) >= MAX_OUTPUT:
            return "output-limit", b""
        if p.returncode:
            stderr.seek(0)
            if any(binary in args for binary in ("/browser/chrome", "/usr/lib/chromium/chromium")) and b"No usable sandbox!" in stderr.read(8192):
                return "browser-sandbox-unavailable", b""
            return "engine-failed", b""
        stdout.seek(0)
        raw = stdout.read(MAX_OUTPUT + 1)
        if len(raw) >= MAX_OUTPUT:
            return "output-limit", b""
        return "complete", raw


def _python(data):
    args = _base() + ["--remount-ro", "/", "--", "/usr/bin/python3", "-I", "-B", "-S", "-"]
    return _execute(args, data)


def probe():
    kind = "sandbox-isolation-probe"
    try:
        status, raw = _python(PROBE)
        if status == "complete" and raw != b"ucli-isolation-probe-v1\n":
            status = "unexpected-result"
        return receipt(kind, status)
    except RuntimeVersionRefused:
        return receipt(kind, "runtime-version-refused", minimum_bubblewrap_version="0.12.0")
    except (OSError, ValueError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused")


def python_reviewed(path, expected_sha256):
    kind = "sandbox-reviewed-python"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        data = _private_bytes(path, expected_sha256)
        status, raw = _python(data)
        if status != "complete":
            return receipt(kind, status)
        return receipt(kind, status, input_sha256=expected_sha256,
                       stdout_sha256=hashlib.sha256(raw).hexdigest(),
                       stdout=raw.decode("utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused")


# Fixed native operations: no shell, caller-selected executable, paths or flags.
OPERATIONS = {
    "sort-lines": ("/usr/bin/sort",),
    "unique-lines": ("/usr/bin/uniq",),
    "count-lines": ("/usr/bin/wc", "-l"),
    "first-ten-lines": ("/usr/bin/head", "-n", "10"),
    "last-ten-lines": ("/usr/bin/tail", "-n", "10"),
    "sha256": ("/usr/bin/sha256sum",),
    "base64-encode": ("/usr/bin/base64", "-w", "0"),
}


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate plan field")
        result[key] = value
    return result


def _load_plan(path, expected):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    data = _private_bytes(path, expected)
    model = json.loads(data, object_pairs_hook=_unique_pairs)
    if (not isinstance(model, dict) or set(model) != {"schema_version", "stdin", "stages"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or not isinstance(model["stdin"], str) or not isinstance(model["stages"], list)
            or not 1 <= len(model["stages"]) <= 8
            or any(not isinstance(stage, str) or stage not in OPERATIONS for stage in model["stages"])):
        raise ValueError("unsupported pipeline plan")
    stdin = model["stdin"].encode("utf-8")
    if len(stdin) > MAX_INPUT:
        raise ValueError("pipeline input limit")
    return stdin, tuple(model["stages"])


def pipeline_plan(path, expected_sha256):
    kind = "sandbox-pipeline-plan"
    try:
        data, stages = _load_plan(path, expected_sha256)
        return receipt(kind, "complete", plan_sha256=expected_sha256,
                       stages=list(stages), stdin_bytes=len(data), executed=False)
    except (OSError, ValueError, RecursionError):
        return receipt(kind, "unavailable-or-refused")


def pipeline_run(path, expected_sha256):
    kind = "sandbox-reviewed-pipeline"
    completed = 0
    try:
        data, stages = _load_plan(path, expected_sha256)
        deadline = time.monotonic() + DEADLINE
        for stage in stages:
            args = _base() + ["--remount-ro", "/", "--", *OPERATIONS[stage]]
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return receipt(kind, "timeout", stages_completed=completed)
            status, data = _execute(args, data, timeout=remaining)
            if status != "complete":
                return receipt(kind, status, stages_completed=completed)
            completed += 1
        return receipt(kind, "complete", plan_sha256=expected_sha256,
                       stages_completed=completed, stdout_sha256=hashlib.sha256(data).hexdigest(),
                       stdout=data.decode("utf-8"))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused", stages_completed=completed)


BROWSER_PROFILE_PROBE = b"""import pathlib, socket, subprocess
status = dict(line.split(':', 1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert int(status['CapEff'].strip(),16) == 0
assert socket.if_nameindex() == [(1, 'lo')]
assert not pathlib.Path('/home').exists()
profile = pathlib.Path('/proc/self/attr/current')
enforced = False
try:
    enforced = profile.read_text().strip().endswith('(enforce)')
except OSError:
    pass
p = subprocess.run(['/usr/bin/unshare','--user','--map-root-user','/usr/bin/true'],
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, timeout=3)
if p.returncode == 0:
    state = 'nested-userns-available'
elif b'uid_map' in p.stderr and b'Operation not permitted' in p.stderr:
    state = 'uid-map-denied'
else:
    state = 'nested-userns-unavailable'
print(state + (' enforced' if enforced else ' unknown'))
"""


def browser_doctor():
    """Fixed compatibility observation; never changes host or browser settings."""
    kind = "headless-browser-profile-diagnostic"
    try:
        status, raw = _execute(_base(browser=True) + ["--remount-ro", "/", "--",
                               "/usr/bin/python3", "-I", "-B", "-S", "-"],
                               BROWSER_PROFILE_PROBE, timeout=8)
        if status != "complete":
            return receipt(kind, status, browser_launch_verified=False)
        states = ("nested-userns-available", "uid-map-denied", "nested-userns-unavailable")
        for state in states:
            for profile in ("enforced", "unknown"):
                if raw == (state + " " + profile + "\n").encode():
                    return receipt(kind, "complete" if state == states[0] else state,
                                   nested_userns_available=state == states[0],
                                   apparmor_enforcement_observed=profile == "enforced",
                                   browser_launch_verified=False)
        return receipt(kind, "unexpected-result", browser_launch_verified=False)
    except (OSError, ValueError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused", browser_launch_verified=False)


def _runtime_digest(root):
    """Fingerprint a reviewed, quiescent, private Chromium tree; not a signature."""
    root = Path(root)
    home = Path.home().resolve(strict=True)
    if (not root.is_absolute() or root.resolve(strict=True) != root
            or home not in root.parents or root.name != "chrome-linux64"
            or not re.fullmatch(r"chromium-[0-9]{4,6}", root.parent.name)):
        raise ValueError("unsupported browser location")
    for path in (root, *root.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("untrusted browser directory")
        if path == home:
            break
    _trusted_binary(root / "chrome", os.getuid())
    return _tree_digest(root, os.getuid(), b"ucli-browser-runtime-tree-v1\n")


def _tree_digest(root, owner, domain):
    """Bounded strict tree fingerprint; caller establishes the root admission."""
    h = hashlib.sha256(domain)
    count = total = 0
    def visit(path, relative, depth):
        nonlocal count, total
        count += 1
        if count > 2048 or depth > 12:
            raise ValueError("runtime entry budget")
        before = path.lstat()
        if before.st_uid != owner or before.st_mode & 0o6022:
            raise ValueError("runtime ownership or mode")
        kind = stat.S_IFMT(before.st_mode)
        if kind == stat.S_IFDIR:
            names = []
            with os.scandir(path) as entries:
                for entry in entries:
                    names.append(entry.name)
                    if len(names) > 2048 - count:
                        raise ValueError("runtime entry budget")
            names.sort()
            h.update((json.dumps(["dir", relative, stat.S_IMODE(before.st_mode)], ensure_ascii=True)+"\n").encode())
            for name in names:
                visit(path / name, relative + "/" + name, depth + 1)
        elif kind == stat.S_IFREG and before.st_nlink == 1:
            if before.st_size > 1024 * 1024 * 1024 - total:
                raise ValueError("runtime byte budget")
            digest = hashlib.sha256()
            n = 0
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
                opened = os.fstat(f.fileno())
                if _identity(opened) != _identity(before):
                    raise ValueError("runtime changed")
                while block := f.read(1024 * 1024):
                    n += len(block)
                    if n > before.st_size:
                        raise ValueError("runtime changed")
                    digest.update(block)
                if n != before.st_size or _identity(os.fstat(f.fileno())) != _identity(before):
                    raise ValueError("runtime changed")
            total += n
            h.update((json.dumps(["file", relative, stat.S_IMODE(before.st_mode), n, digest.hexdigest()], ensure_ascii=True)+"\n").encode())
        else:
            raise ValueError("unsupported runtime entry")
        if _identity(path.lstat()) != _identity(before):
            raise ValueError("runtime changed")
    visit(root, ".", 0)
    return root, h.hexdigest(), count, total


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


def browser_inventory(runtime_dir):
    kind = "headless-local-runtime-fingerprint"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        _, digest, count, size = _runtime_digest(runtime_dir)
        return receipt(kind, "complete", runtime_sha256=digest, entries=count,
                       bytes=size, provenance_verified=False)
    except (OSError, ValueError):
        return receipt(kind, "unavailable-or-refused")


def _browser_runtime(runtime_dir, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid browser identity")
    root, digest, _, _ = _runtime_digest(runtime_dir)
    if not hmac.compare_digest(digest, expected):
        raise ValueError("browser digest mismatch")
    return root

def _browser(data, runtime_dir, expected):
    args = _base(browser=True)
    root = _browser_runtime(runtime_dir, expected)
    # Preserve Chromium's own sandbox: never pass --no-sandbox.
    args += ["--ro-bind", str(root), "/browser"]
    return _chromium(args, data, "/browser/chrome")


def _chromium(args, data, binary, *, execute=None):
    # Only fixed local fixture URL and fixed browser options.
    if binary not in ("/browser/chrome", "/usr/lib/chromium/chromium"):
        raise ValueError("unsupported browser executable")
    if Path("/etc/fonts").is_dir():
        args += ["--ro-bind", "/etc/fonts", "/etc/fonts"]
    args += ["--file", "0", "/fixture.html", "--remount-ro", "/", "--",
             binary, "--headless", "--no-first-run",
             "--no-default-browser-check", "--disable-background-networking",
             "--disable-dev-shm-usage", "--disable-gpu",
             "--user-data-dir=/tmp/home/profile", "--timeout=5000",
             "--dump-dom", "file:///fixture.html"]
    return (_execute if execute is None else execute)(args, data)


def browser_fixture(runtime_dir, browser_sha256):
    kind = "headless-fixed-browser-fixture"
    try:
        status, raw = _browser(FIXTURE, runtime_dir, browser_sha256)
        if status == "complete" and b'<p id="result">ucli-render-verified</p>' not in raw:
            status = "unexpected-result"
        return receipt(kind, status, browser_runtime_tree_pin_matched=True, provenance_verified=False,
                       dom_sha256=hashlib.sha256(raw).hexdigest() if status == "complete" else None)
    except (OSError, ValueError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused")


def browser_render(path, expected_sha256, runtime_dir, browser_sha256):
    kind = "headless-reviewed-html"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        data = _private_bytes(path, expected_sha256)
        # A render requires the fixed JavaScript fixture to pass first.
        qualification = browser_fixture(runtime_dir, browser_sha256)
        if not qualification["ok"]:
            return receipt(kind, qualification["status"])
        status, raw = _browser(data, runtime_dir, browser_sha256)
        if status != "complete":
            return receipt(kind, status)
        if not raw:
            return receipt(kind, "unexpected-result")
        return receipt(kind, status, input_sha256=expected_sha256,
                       browser_runtime_tree_pin_matched=True, provenance_verified=False,
                       dom_sha256=hashlib.sha256(raw).hexdigest(), dom=raw.decode("utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return receipt(kind, "unavailable-or-refused")
