"""BrowserGuard and Capture: guarded, pinned, offline system Chromium.

No host output mount. Return bounded binary data from the private namespace;
publish only via exclusive creation in a verified owner-private directory.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import time
import uuid
import zlib

from . import sandbox_lab as lab, browser_system as browser, resource_guard as guard

WIDTH, HEIGHT = 1280, 720
# Fixed trusted wrapper; HTML never becomes shell or Python source.
# Chromium's stdout is discarded for captures; only the bounded artifact
# from the private tmpfs crosses the boundary.
CAPTURE = """import os, stat, subprocess, sys
kind = sys.argv[1]
path, flags = {
    'png': ('/tmp/capture.png', ['--window-size=1280,720','--screenshot=/tmp/capture.png']),
    'pdf': ('/tmp/capture.pdf', ['--print-to-pdf=/tmp/capture.pdf','--no-pdf-header-footer']),
}[kind]
cmd = ['/usr/lib/chromium/chromium','--headless','--no-first-run',
       '--no-default-browser-check','--disable-background-networking',
       '--disable-dev-shm-usage','--disable-gpu',
       '--user-data-dir=/tmp/home/profile','--timeout=5000',*flags,'file:///fixture.html']
p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=24)
if p.returncode:
    sys.exit(72)
with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as f:
    info = os.fstat(f.fileno())
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size < 4194304:
        sys.exit(73)
    data = f.read(4194305)
    if len(data) != info.st_size:
        sys.exit(73)
sys.stdout.buffer.write(data)
"""


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, runtime_profile="system-chromium-v1",
                       resource_profile="browserguard-v2", memory_max_bytes=1073741824,
                       tasks_max=256, swap_max_bytes=0, cpu_quota_percent=200,
                       resource_admission_verified=status == "complete",
                       native_sandbox_independently_verified=False, provenance_verified=False,
                       **fields)


def _run(data, expected, mode="dom", *, deadline=None):
    browser._verify(expected)
    args = lab._base(browser=True)
    def execute(args, data):
        if deadline is None:
            return _execute(args, data)
        remaining = min(40, deadline - time.monotonic())
        if remaining <= 0:
            return "timeout", b""
        return guard._run_isolated(args, data, timeout=remaining, profile="browserguard-v2")
    if mode == "dom":
        # Reuse exactly the existing browser argument constructor.
        # The execution backend is explicit and cannot fall back.
        status, raw = lab._chromium(args, data, browser.BINARY, execute=execute)
    elif mode in ("png", "pdf"):
        if Path("/etc/fonts").is_dir():
            args += ["--ro-bind", "/etc/fonts", "/etc/fonts"]
        args += ["--file", "0", "/fixture.html", "--remount-ro", "/", "--",
                 "/usr/bin/python3", "-I", "-B", "-S", "-c", CAPTURE, mode]
        status, raw = execute(args, data)
    else:
        raise ValueError("unsupported capture mode")
    browser._verify(expected)
    if status == "complete" and deadline is not None and time.monotonic() >= deadline:
        return "timeout", b""
    return status, raw


def _execute(args, data):
    return guard._run_isolated(args, data, timeout=40, profile="browserguard-v2")


def fixture(browser_sha256):
    kind = "headless-guarded-system-fixture"
    try:
        status, raw = _run(lab.FIXTURE, browser_sha256)
        if status == "complete" and b'<p id="result">ucli-render-verified</p>' not in raw:
            status = "unexpected-result"
        return _receipt(kind, status, dom_sha256=hashlib.sha256(raw).hexdigest() if status == "complete" else None)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def render(path, expected_sha256, browser_sha256):
    kind = "headless-guarded-system-render"
    try:
        if sys.platform != "linux" or os.getuid() == 0:
            raise ValueError("non-root Linux required")
        data = lab._private_bytes(path, expected_sha256)
        admitted = fixture(browser_sha256)
        if not admitted["ok"]:
            return _receipt(kind, admitted["status"])
        status, raw = _run(data, browser_sha256)
        if status != "complete":
            return _receipt(kind, status)
        if not raw:
            return _receipt(kind, "unexpected-result")
        return _receipt(kind, "complete", input_sha256=expected_sha256,
                        dom_sha256=hashlib.sha256(raw).hexdigest(), dom=raw.decode("utf-8"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")


def _validate(raw, mode):
    if not 0 < len(raw) < guard.BROWSER_OUTPUT:
        raise ValueError("artifact size")
    if mode == "pdf":
        # Envelope only, not a complete PDF validator or safe-content guarantee.
        if not re.match(rb"%PDF-[12]\.\d(?:\r?\n)", raw) or not raw.rstrip().endswith(b"%%EOF"):
            raise ValueError("invalid PDF envelope")
        return {}
    if mode != "png" or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("invalid PNG envelope")
    pos, chunks, seen_idat = 8, 0, False
    while pos + 12 <= len(raw):
        size = struct.unpack_from(">I", raw, pos)[0]
        end = pos + 12 + size
        if end > len(raw):
            raise ValueError("truncated PNG")
        tag = raw[pos+4:pos+8]
        payload = raw[pos+8:end-4]
        crc = struct.unpack_from(">I", raw, end-4)[0]
        if zlib.crc32(tag + payload) != crc:
            raise ValueError("PNG CRC mismatch")
        chunks += 1
        if chunks > 4096:
            raise ValueError("PNG chunk budget")
        if chunks == 1:
            if tag != b"IHDR" or size != 13 or struct.unpack_from(">II", payload) != (WIDTH, HEIGHT):
                raise ValueError("unexpected PNG dimensions")
        elif tag == b"IHDR":
            raise ValueError("duplicate PNG header")
        if tag == b"IDAT":
            seen_idat = True
        if tag == b"IEND":
            if size or end != len(raw) or not seen_idat:
                raise ValueError("invalid PNG end")
            return {"width": WIDTH, "height": HEIGHT}
        pos = end
    raise ValueError("missing PNG end")


def _destination(path, mode):
    p = Path(path)
    if not p.is_absolute() or p.name in ("", ".", "..") or p.suffix != "." + mode:
        raise ValueError("absolute artifact path and matching extension required")
    if p.parent.resolve(strict=True) != p.parent:
        raise ValueError("noncanonical destination")
    fd = os.open(p.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("owner-private destination directory required")
        try:
            os.stat(p.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return fd, p.name
        raise ValueError("destination exists")
    except BaseException:
        os.close(fd)
        raise


def _directory_current(fd, parent):
    info = os.fstat(fd)
    now = Path(parent).lstat()
    return (os.path.samestat(info, now) and stat.S_ISDIR(now.st_mode)
            and now.st_uid == os.getuid() and stat.S_IMODE(now.st_mode) == 0o700
            and Path(parent).resolve(strict=True) == Path(parent))


def _publish(fd, name, raw, *, parent=None):
    """Stage privately, verify bytes, atomically create without overwrite."""
    stage = ".ucli-capture-" + uuid.uuid4().hex
    created = False
    linked = False
    staged_identity = None

    def publish():
        nonlocal created, linked, staged_identity
        if parent is not None and not _directory_current(fd, parent):
            return "destination-refused"
        file_fd = os.open(stage, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        created = True
        with os.fdopen(file_fd, "w+b") as stream:
            staged_identity = os.fstat(stream.fileno())
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            info = os.fstat(stream.fileno())
            stream.seek(0)
            if (stream.read(len(raw)+1) != raw or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise ValueError("artifact staging readback failed")
            if not os.path.samestat(info, os.stat(stage,dir_fd=fd,follow_symlinks=False)):
                raise ValueError("artifact staging changed")
            if parent is not None and not _directory_current(fd, parent):
                return "destination-refused"
            os.link(stage, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            linked = True
            os.unlink(stage, dir_fd=fd)
            created = False
            os.fsync(fd)
            final = os.stat(name,dir_fd=fd,follow_symlinks=False)
            if (not os.path.samestat(info,final) or final.st_nlink != 1
                    or final.st_uid != os.getuid() or stat.S_IMODE(final.st_mode) != 0o600
                    or (parent is not None and not _directory_current(fd, parent))):
                return "publication-unconfirmed"
            stream.seek(0)
            if stream.read(len(raw)+1) != raw:
                return "publication-unconfirmed"
        return "complete"

    try:
        status = publish()
    except (OSError, ValueError):
        status = "publication-unconfirmed" if linked else "destination-refused"
    finally:
        if created:
            # Never delete a replacement inode or the final destination.
            # A failed cleanup is distinct from an ordinary refusal.
            try:
                current = os.stat(stage, dir_fd=fd, follow_symlinks=False)
                if staged_identity is None or not os.path.samestat(staged_identity, current):
                    raise ValueError("staging identity unconfirmed")
                os.unlink(stage, dir_fd=fd)
                os.fsync(fd)
            except (OSError, ValueError):
                status = "publication-unconfirmed" if linked else "stage-cleanup-unconfirmed"
    return status


def capture(path, expected_sha256, browser_sha256, output, mode):
    kind = "headless-guarded-system-capture"
    fd = None
    try:
        if sys.platform != "linux" or os.getuid() == 0 or mode not in ("png", "pdf"):
            raise ValueError("unsupported capture")
        data = lab._private_bytes(path, expected_sha256)
        fd, name = _destination(output, mode)
        admitted = fixture(browser_sha256)
        if not admitted["ok"]:
            return _receipt(kind, admitted["status"])
        status, raw = _run(data, browser_sha256, mode)
        if status != "complete":
            return _receipt(kind, status)
        fields = _validate(raw, mode)
        status = _publish(fd, name, raw, parent=Path(output).parent)
        if status != "complete":
            return _receipt(kind, status)
        return _receipt(kind, "complete", input_sha256=expected_sha256,
                        format=mode, artifact_sha256=hashlib.sha256(raw).hexdigest(),
                        artifact_bytes=len(raw), **fields)
    except (OSError, ValueError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")
    finally:
        if fd is not None:
            os.close(fd)


def png(path, expected_sha256, browser_sha256, output):
    return capture(path, expected_sha256, browser_sha256, output, "png")


def pdf(path, expected_sha256, browser_sha256, output):
    return capture(path, expected_sha256, browser_sha256, output, "pdf")
