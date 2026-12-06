"""Owner-local GitHub identity verification candidate; no persistent credentials.

This module is not an authorization boundary or a production vault adapter.
"""
import getpass
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import warnings

GH = Path('/usr/bin/gh')
EXPECTED_LOGIN = 'GoreeCloud'
PAT = re.compile(r'github_pat_[A-Za-z0-9_]{20,240}\Z', re.ASCII)
OUTPUT_LIMIT = 128
TIME_LIMIT = 15


def doctor():
    """Metadata only. Never query a vault, GitHub, or credential values."""
    try:
        if not sys.platform.startswith('linux'):
            raise OSError('Unsupported platform')
        for parent in (GH.parent, GH.parent.parent, Path("/")):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise OSError("Untrusted executable parent")
        info = GH.lstat()
        ready = (stat.S_ISREG(info.st_mode) and info.st_uid == 0
                 and not info.st_mode & 0o022 and os.access(GH, os.X_OK))
    except OSError:
        ready = False
    return {'schema_version': 1, 'github_cli_ready': ready,
            'vault_adapter_qualified': False, 'remote_execution_allowed': False,
            'persistent_authentication': False, 'credential_accessed': False}


def _run_bounded(args, env, cwd, timeout=TIME_LIMIT, cap=OUTPUT_LIMIT):
    """Internal Linux runner; only fixed gh invocation is exposed to CLI.

    Do not buffer provider-controlled output beyond cap + 1. Keep the leader
    unreaped while terminating its group on failure. This is not containment
    of a hostile executable or descendants that escape the process group.
    """
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True, close_fds=True) as proc:
        output = bytearray()
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not sel.select(remaining):
                        raise TimeoutError("Provider deadline")
                    chunk = os.read(proc.stdout.fileno(), min(4096, cap + 1 - len(output)))
                    if not chunk:
                        break
                    output.extend(chunk)
                    if len(output) > cap:
                        raise ValueError("Provider output exceeded limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Provider deadline")
            code = proc.wait(timeout=remaining)
            return code, bytes(output)
        except BaseException:
            # The leader has not been reaped by poll()/wait() on the failure
            # path except if wait itself succeeded, in which case we returned.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                proc.wait()
            raise


def _verify_token(token):
    """Fixed identity probe; token is never put in argv or returned."""
    if not isinstance(token, str) or not PAT.fullmatch(token):
        raise ValueError('Fine-grained token format rejected')
    if not doctor()['github_cli_ready']:
        raise ValueError('Approved GitHub CLI executable unavailable')
    try:
        with tempfile.TemporaryDirectory(prefix='ucli-github-', dir='/tmp') as private:
            env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                   'HOME': private, 'GH_CONFIG_DIR': private,
                   'GH_TOKEN': token, 'GH_PROMPT_DISABLED': '1',
                   'GH_NO_UPDATE_NOTIFIER': '1', 'NO_COLOR': '1'}
            try:
                code, output = _run_bounded(
                    [str(GH), 'api', '--hostname', 'github.com', 'user', '--jq', '.login'],
                    env, private)
            finally:
                env.pop('GH_TOKEN', None)
            expected = EXPECTED_LOGIN.encode('ascii')
            if code != 0 or output not in (expected, expected + b'\n'):
                raise ValueError('GitHub identity verification failed')
    except (OSError, subprocess.SubprocessError, KeyboardInterrupt):
        raise ValueError('GitHub identity verification unavailable') from None
    return {'schema_version': 1, 'authenticated': True, 'expected_account': True,
            'persistent_authentication': False, 'vault_adapter_qualified': False}


def verify():
    """Private owner terminal only. No real token in automated tests or Mesh."""
    if not sys.platform.startswith('linux'):
        raise ValueError('Linux qualification required')
    if not (sys.stdin.isatty() and sys.stdout.isatty() and sys.stderr.isatty()):
        raise ValueError('Private interactive terminal required')
    # Do not allow a fallback that echoes hidden input. Disable core dumps in
    # this process and its child before reading any sensitive information.
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            token = getpass.getpass('Fine-grained GitHub token (hidden): ')
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt, OSError):
        raise ValueError('Private credential entry cancelled or unavailable') from None
    try:
        return _verify_token(token)
    finally:
        del token  # Not a guarantee of memory erasure in Python.
