"""Fixed Linux sandboxed capability listings; no live connection or key access."""
import os
import re
import selectors
import stat
import subprocess
import sys
import time

from . import sandbox_lab as lab

_LIMIT = 32768
_TIMEOUT = 5.0
_TOOLS = {
    "openssl-kem": ("/usr/bin/openssl", "list", "-kem-algorithms"),
    "openssl-tls-groups": ("/usr/bin/openssl", "list", "-tls-groups"),
    "openssh-kex": ("/usr/bin/ssh", "-F", "/dev/null", "-Q", "kex"),
    "openssl-signature": ("/usr/bin/openssl", "list", "-signature-algorithms"),
}
_KEMS = frozenset(("ml-kem-512", "ml-kem-768", "ml-kem-1024",
                   "mlkem512", "mlkem768", "mlkem1024", "x25519mlkem768",
                   "x448mlkem1024", "secp256r1mlkem768", "secp384r1mlkem1024"))
_KEX = frozenset(("mlkem768x25519-sha256", "sntrup761x25519-sha512",
                  "sntrup761x25519-sha512@openssh.com"))
_ESTABLISHMENT_PROBES = ("openssl-kem", "openssl-tls-groups", "openssh-kex")
_SIGNATURES = frozenset(
    [f"ml-dsa-{level}" for level in (44, 65, 87)] +
    [f"mldsa{level}" for level in (44, 65, 87)] +
    [f"slh-dsa-{family}-{level}{variant}"
     for family in ("sha2", "shake") for level in (128, 192, 256)
     for variant in ("s", "f")]
)
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@+-]{0,127}\Z", re.ASCII)


def _trusted(path):
    try:
        s = os.lstat(path)
        return (stat.S_ISREG(s.st_mode) and s.st_uid == 0 and
                not s.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
                and bool(s.st_mode & stat.S_IXUSR))
    except OSError:
        return False


def _tokens(kind, raw):
    # Strict shape, bounded output and allowlist projection; no raw output.
    if not raw or len(raw) > _LIMIT:
        raise ValueError("invalid listing")
    text = raw.decode("ascii").strip()
    if kind in ("openssl-kem", "openssl-signature"):
        names = []
        for line in text.splitlines():
            left, sep, provider = line.strip().rpartition(" @ ")
            if not sep or provider != "default":
                raise ValueError("unexpected provider listing")
            if left.startswith("{ ") and left.endswith(" }"):
                names.extend(x.strip() for x in left[2:-2].split(","))
            else:
                names.append(left)
    elif kind == "openssl-tls-groups":
        names = text.split(":")
    elif kind == "openssh-kex":
        names = text.splitlines()
    else:
        raise ValueError("invalid listing kind")
    slash_aliases = {"RSA-SHA2-512/224", "RSA-SHA2-512/256"} if kind == "openssl-signature" else set()
    if not names or len(names) > 512 or any(not _TOKEN.fullmatch(x) and x not in slash_aliases for x in names):
        raise ValueError("unexpected listing shape")
    known = _SIGNATURES if kind == "openssl-signature" else (_KEX if kind == "openssh-kex" else _KEMS)
    return sorted({x.lower() for x in names} & known)


def _query(kind):
    argv = _TOOLS[kind]
    if not all(_trusted(p) for p in ("/usr/bin/bwrap", argv[0])):
        return None, "trusted-executable-unavailable"
    try:
        lab._require_bwrap()
    except lab.RuntimeVersionRefused:
        return None, "runtime-version-refused"
    # Synthetic identity only; never mount the host /etc, home or SSH agent.
    cmd = ["/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
           "--cap-drop", "ALL", "--ro-bind", "/usr", "/usr",
           "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
           "--symlink", "usr/lib64", "/lib64", "--proc", "/proc", "--dev", "/dev",
           "--tmpfs", "/tmp", "--dir", "/etc", "--ro-bind-data", "0", "/etc/passwd",
           "--chdir", "/tmp", "--clearenv", "--setenv", "PATH", "/usr/bin",
           "--setenv", "HOME", "/tmp", "--setenv", "LC_ALL", "C",
           "--setenv", "OPENSSL_CONF", "/dev/null", *argv]
    passwd = f"probe:x:{os.getuid()}:{os.getgid()}:Probe:/tmp:/bin/false\n".encode("ascii")
    p = None
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin", "LC_ALL": "C"},
                             cwd="/", close_fds=True)
        deadline = time.monotonic() + _TIMEOUT
        p.stdin.write(passwd)
        p.stdin.close()
        output = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    return None, "timeout"
                chunk = os.read(p.stdout.fileno(), min(4096, _LIMIT + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > _LIMIT:
                    return None, "output-limit"
        if p.wait(timeout=max(0.01, deadline - time.monotonic())) != 0:
            return None, "probe-unavailable"
        return _tokens(kind, bytes(output)), None
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except (OSError, ValueError, UnicodeError):
        return None, "probe-unavailable"
    finally:
        if p is not None:
            if p.poll() is None:
                p.kill()
                p.wait()
            if p.stdin and not p.stdin.closed:
                p.stdin.close()
            if p.stdout:
                p.stdout.close()


def discover():
    """Report exact allowlisted listing observations, not enabled or negotiated state."""
    return _discover(_ESTABLISHMENT_PROBES)


def signatures():
    """Separate signature listing; preserves the existing discovery receipt."""
    return _discover(("openssl-signature",))


def _discover(kinds):
    rows = []
    for kind in kinds:
        if sys.platform != "linux":
            names, reason = None, "unsupported-platform"
        else:
            names, reason = _query(kind)
        rows.append({"probe": kind, "state": "reported" if names is not None else "unknown",
                     "reported_pq_identifiers": names, "reason": reason})
    return {"schema_version": 1, "kind": "isolated-native-capability-listings",
            "live_negotiation_verified": False, "deployment_compliance_assessed": False,
            "effective_configuration_assessed": False, "probes": rows}
