"""Owner-local exact-item Vaultwarden candidate. Not an unattended broker."""
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import warnings
from . import github

ITEM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
ORIGIN = re.compile(r"https://[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z")
MAX_RECORD = 65536
MAX_EXECUTABLE = 256 * 1024 * 1024


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _json(raw):
    if not isinstance(raw, bytes) or len(raw) > MAX_RECORD:
        raise ValueError("Vault response refused")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Vault response refused") from None


def _select(raw, item_id):
    if not isinstance(item_id, str) or not ITEM.fullmatch(item_id):
        raise ValueError("Exact vault item UUID required")
    item = _json(raw)
    login = item.get("login")
    if item.get("id") != item_id or type(item.get("type")) is not int or item["type"] != 1 or item.get("deletedDate") is not None or not isinstance(login, dict):
        raise ValueError("Selected vault login refused")
    token = login.get("password")
    if not isinstance(token, str) or not github.PAT.fullmatch(token):
        raise ValueError("Selected vault credential format refused")
    return token


def _pin(path, expected):
    if not SHA.fullmatch(expected):
        raise ValueError("Independently approved executable digest required")
    # Owner-controlled quiescent paths only; no claim of race-free execution.
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700 or st.st_nlink != 1 or not 0 < st.st_size <= MAX_EXECUTABLE:
        raise ValueError("Vault executable refused")
    h = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        before = os.fstat(f.fileno())
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            raise ValueError("Vault executable changed")
        total = 0
        while chunk := f.read(65536):
            total += len(chunk)
            if total > MAX_EXECUTABLE:
                raise ValueError("Vault executable exceeds limit")
            h.update(chunk)
        after = os.fstat(f.fileno())
        if total != st.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            raise ValueError("Vault executable changed")
    if h.hexdigest() != expected:
        raise ValueError("Vault executable digest mismatch")


def _provider(home, wrapper_sha, binary_sha):
    # Reuse the existing reviewed owner-local wrapper and profile, never create
    # a new profile or use the Automation Testing profile.
    path = home / ".local/bin/gc-vault"
    for folder in (home, home / ".local", path.parent):
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("Vault executable directory refused")
    _pin(path, wrapper_sha)
    _pin(path.with_name("bw"), binary_sha)
    return path


def _retrieve(run, item_id, expected_origin, expected_email):
    """Fixed status then exact-item read; injected for synthetic tests."""
    if not ITEM.fullmatch(item_id) or not ORIGIN.fullmatch(expected_origin) or not expected_email or len(expected_email) > 254:
        raise ValueError("Private vault selection refused")
    code, raw = run(["status"])
    if code:
        raise ValueError("Vault status unavailable")
    state = _json(raw)
    if state.get("status") != "unlocked" or state.get("serverUrl") != expected_origin or state.get("userEmail") != expected_email:
        raise ValueError("Expected unlocked vault account required")
    code, raw = run(["get", "item", item_id])
    if code:
        raise ValueError("Exact vault item unavailable")
    return _select(raw, item_id)


def verify_vault():
    """Development-only, explicit owner-local interactive read; no unlock."""
    if not sys.platform.startswith("linux") or os.getuid() == 0:
        raise ValueError("Non-root Linux owner terminal required")
    if not all(s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr)):
        raise ValueError("Private interactive terminal required")
    if any(k in os.environ for k in ("SSH_CONNECTION", "SSH_TTY", "CI")):
        raise ValueError("Remote or CI invocation refused")
    import pwd
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    session = os.environ.get("BW_SESSION")
    if not session or len(session) > 4096 or any(c.isspace() for c in session):
        raise ValueError("Owner-local unlocked vault session required")
    if not github.doctor()["github_cli_ready"]:
        raise ValueError("Approved GitHub CLI executable unavailable")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            item_id = getpass.getpass("Existing exact vault item UUID (hidden): ")
            origin = getpass.getpass("Expected vault HTTPS origin (hidden): ")
            email = getpass.getpass("Expected vault account email (hidden): ")
            wrapper_sha = getpass.getpass("Independently approved gc-vault SHA-256: ")
            binary_sha = getpass.getpass("Independently approved bw SHA-256: ")
            consent = getpass.getpass("Type VERIFY EXISTING ITEM to authorize this one read: ")
        if consent != "VERIFY EXISTING ITEM":
            raise ValueError("Vault read not approved")
        home = Path(pwd.getpwuid(os.getuid()).pw_dir)
        path = _provider(home, wrapper_sha, binary_sha)
        with tempfile.TemporaryDirectory(prefix="ucli-vault-read-", dir="/tmp") as private:
            env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "BW_SESSION": session}
            def run(args):
                return github._run_bounded([str(path), *args], env, private, timeout=15, cap=MAX_RECORD)
            try:
                token = _retrieve(run, item_id, origin, email)
            finally:
                env.pop("BW_SESSION", None)
        try:
            result = github._verify_token(token)
        finally:
            del token
        result["vault_item_verified"] = True
        result["vault_adapter_qualified"] = False
        return result
    except (OSError, ValueError, RecursionError, KeyError, subprocess.SubprocessError, getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        # Never expose provider values, paths, item IDs or untrusted errors.
        raise ValueError("Owner-local vault identity verification refused or unavailable") from None
    finally:
        del session
