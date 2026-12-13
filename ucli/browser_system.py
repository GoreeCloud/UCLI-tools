"""BrowserLab system Chromium: fixed root-owned runtime, offline reviewed HTML.

No package installation, runtime selection via environment, or remote grant.
Tree digest is continuity evidence, not package provenance or a full OS pin.
"""
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

from . import sandbox_lab as lab

ROOT = Path("/usr/lib/chromium")
BINARY = "/usr/lib/chromium/chromium"
DOMAIN = b"ucli-browser-system-tree-v1\n"


def _inventory():
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    if ROOT.resolve(strict=True) != ROOT:
        raise ValueError("system runtime path changed")
    for p in (ROOT, *ROOT.parents):
        info = p.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("system runtime ancestor not trusted")
    lab._trusted_binary(ROOT / "chromium", 0)
    return lab._tree_digest(ROOT, 0, DOMAIN)


def _verify(expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("lowercase runtime SHA-256 required")
    _, digest, _, _ = _inventory()
    if not hmac.compare_digest(digest, expected):
        raise ValueError("system runtime drift")


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, runtime_profile="system-chromium-v1",
                       provenance_verified=False, native_sandbox_independently_verified=False,
                       aggregate_resource_qualified=False, **fields)


def inventory():
    kind = "headless-system-runtime-fingerprint"
    try:
        _, digest, count, size = _inventory()
        return _receipt(kind, "complete", runtime_sha256=digest, entries=count, bytes=size)
    except (OSError, ValueError):
        return _receipt(kind, "unavailable-or-refused")


def _render(data, expected):
    _verify(expected)
    status, raw = lab._chromium(lab._base(browser=True), data, BINARY)
    # A package update during launch invalidates even an otherwise good result.
    _verify(expected)
    return status, raw


def fixture(browser_sha256):
    kind = "headless-system-browser-fixture"
    try:
        status, raw = _render(lab.FIXTURE, browser_sha256)
        if status == "complete" and b'<p id="result">ucli-render-verified</p>' not in raw:
            status = "unexpected-result"
        return _receipt(kind, status, browser_runtime_tree_pin_matched=True,
                        dom_sha256=hashlib.sha256(raw).hexdigest() if status == "complete" else None)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def render(path, expected_sha256, browser_sha256):
    kind = "headless-system-reviewed-html"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        data = lab._private_bytes(path, expected_sha256)
        qualification = fixture(browser_sha256)
        if not qualification["ok"]:
            return _receipt(kind, qualification["status"])
        status, raw = _render(data, browser_sha256)
        if status != "complete":
            return _receipt(kind, status)
        if not raw:
            return _receipt(kind, "unexpected-result")
        return _receipt(kind, status, input_sha256=expected_sha256,
                        browser_runtime_tree_pin_matched=True,
                        dom_sha256=hashlib.sha256(raw).hexdigest(), dom=raw.decode("utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")
