#!/usr/bin/env python3
"""Explicit channel-scoped private Linux install; no PATH or system changes."""
import argparse
from contextlib import contextmanager
import fcntl
import gzip
import io
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import tarfile
import tempfile

import package as pkg

MARKER = b"goreecloud-cli-adm-private-install-v1\n"
STABLE_MARKER = b"goreecloud-cli-adm-private-stable-install-v1\n"
RELEASE = re.compile(r"release-[0-9a-f]{40}-[0-9a-f]{64}")
EXPANDED_LIMIT = 32 * 1024 * 1024


def marker(channel):
    pkg.namespace(channel)
    return MARKER if channel == "development" else STABLE_MARKER


def canonical(path):
    p = Path(path).absolute()
    if p.resolve(strict=True) != p:
        raise ValueError("canonical path required")
    return p


def private_dir(path):
    p = canonical(path)
    s = p.stat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise ValueError("private owner-only directory required")
    return p


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def initialize(prefix, channel="development"):
    expected_marker = marker(channel)
    p = Path(prefix).absolute()
    canonical(p.parent)
    p.mkdir(mode=0o700, exist_ok=False)
    pkg.write_new(p / "marker", expected_marker)
    pkg.write_new(p / "lock", b"")
    sync_dir(p)
    sync_dir(p.parent)


@contextmanager
def locked(prefix, channel="development"):
    expected_marker = marker(channel)
    p = private_dir(prefix)
    if pkg.bounded(p / "marker", 128) != expected_marker:
        raise ValueError("unrecognized installation")
    fd = os.open(p / "lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1:
            raise ValueError("unsafe installation lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield p
    finally:
        os.close(fd)


def current(p):
    link = p / "current"
    try:
        s = link.lstat()
    except FileNotFoundError:
        return "none"
    if not stat.S_ISLNK(s.st_mode) or s.st_uid != os.geteuid():
        raise ValueError("unrecognized current pointer")
    target = os.readlink(link)
    if not RELEASE.fullmatch(target):
        raise ValueError("unsafe current pointer")
    private_dir(p / target)
    return target


def local_target():
    if platform.system() != "Linux":
        raise ValueError("only native Linux installation qualified")
    arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if arch is None:
        raise ValueError("unsupported native architecture")
    return "linux-" + arch


def package_files(data, target):
    # Bound expanded archive before parsing, and never extract archive paths.
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        raw = gz.read(EXPANDED_LIMIT + 1)
    if len(raw) > EXPANDED_LIMIT:
        raise ValueError("expanded package too large")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for m in tar:
            name = m.name
            if (len(files) >= 32 or name in files or m.type != tarfile.REGTYPE or
                    m.pax_headers or m.uid != 0 or m.gid != 0 or m.mtime != 0):
                raise ValueError("unexpected archive member")
            if name not in ("gc-adm", "README.md", "LICENSE") and not re.fullmatch(r"notices/[A-Za-z0-9.-]{1,80}", name):
                raise ValueError("unexpected member path")
            if m.mode != (0o755 if name == "gc-adm" else 0o644):
                raise ValueError("unexpected file mode")
            cap = EXPANDED_LIMIT if name == "gc-adm" else 256 * 1024
            if not 0 < m.size <= cap:
                raise ValueError("invalid member size")
            f = tar.extractfile(m)
            if f is None:
                raise ValueError("missing member")
            blob = f.read(cap + 1)
            if len(blob) != m.size:
                raise ValueError("member size mismatch")
            files[name] = blob
    if not {"gc-adm", "README.md", "LICENSE", "notices/Go-LICENSE", "notices/Go-PATENTS"} <= files.keys():
        raise ValueError("required package members missing")
    binary = files["gc-adm"]
    expected = {"linux-amd64": 62, "linux-arm64": 183}[target]
    if len(binary) < 64 or binary[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", binary, 18)[0] != expected:
        raise ValueError("wrong native ELF architecture")
    return files


def existing_matches(p, files):
    private_dir(p)
    private_dir(p / "notices")
    actual = {x.name for x in p.iterdir()}
    notices = {x.name for x in (p / "notices").iterdir()}
    if actual != {"gc-adm", "README.md", "LICENSE", "notices"} or notices != {n.split("/")[1] for n in files if n.startswith("notices/")}:
        raise ValueError("retained release layout changed")
    for name, data in files.items():
        path = p / name
        s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_nlink != 1 or stat.S_IMODE(s.st_mode) != (0o700 if name == "gc-adm" else 0o600) or pkg.bounded(path, EXPANDED_LIMIT) != data:
            raise ValueError("retained release changed")


def activate(prefix, directory, allowed_signers, principal, ref, expected_current, channel="development", expected_version=None):
    # Owner-only trusted ancestors are required. This is not an installer for
    # shared adversarial directories. Every activation, including rollback,
    # re-verifies the full signed bundle against current independent trust.
    with locked(prefix, channel) as p:
        if current(p) != expected_current:
            raise ValueError("current release changed; inspect before activation")
        bundle = canonical(directory)
        trust = canonical(allowed_signers)
        if p == bundle or p in bundle.parents or bundle in p.parents or p in trust.parents:
            raise ValueError("installation, package and trust locations must be separate")
        target = local_target()
        manifest, data = pkg.verify(bundle, trust, principal, ref, selected_target=target, channel=channel, expected_version=expected_version)
        files = package_files(data, target)
        release = "release-" + manifest["source_commit"] + "-" + pkg.digest(data)
        dest = p / release
        if os.path.lexists(dest):
            existing_matches(dest, files)
        else:
            with tempfile.TemporaryDirectory(prefix=".stage-", dir=p) as tmp:
                staging = Path(tmp) / "release"
                staging.mkdir(mode=0o700)
                (staging / "notices").mkdir(mode=0o700)
                for name, blob in files.items():
                    out = staging / name
                    pkg.write_new(out, blob)
                    if name == "gc-adm":
                        out.chmod(0o700)
                        with out.open("rb") as f:
                            os.fsync(f.fileno())
                sync_dir(staging / "notices")
                sync_dir(staging)
                existing_matches(staging, files)
                os.rename(staging, dest)
                sync_dir(p)
        with tempfile.TemporaryDirectory(prefix=".pointer-", dir=p) as tmp:
            link = Path(tmp) / "next"
            link.symlink_to(release)
            # Only the known pointer is replaced. No user data is touched.
            os.replace(link, p / "current")
            sync_dir(p)
        return release


def deactivate(prefix, expected_current, channel="development"):
    with locked(prefix, channel) as p:
        if expected_current == "none" or current(p) != expected_current:
            raise ValueError("current release changed; inspect before removal")
        (p / "current").unlink()
        sync_dir(p)


def status(prefix, channel="development"):
    with locked(prefix, channel) as p:
        return current(p)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("init", "status", "activate", "deactivate"):
        s = sub.add_parser(name)
        s.add_argument("--prefix", required=True)
        s.add_argument("--channel", choices=("development", "stable"), default="development")
        if name in ("activate", "deactivate"):
            s.add_argument("--expected-current", required=True)
        if name == "activate":
            s.add_argument("--expected-version")
            for arg in ("directory", "allowed-signers", "principal", "source-ref"):
                s.add_argument("--" + arg, required=True)
    a = parser.parse_args()
    if a.action == "init":
        initialize(a.prefix, a.channel)
    elif a.action == "status":
        print(status(a.prefix, a.channel))
    elif a.action == "deactivate":
        deactivate(a.prefix, a.expected_current, a.channel)
    else:
        print(activate(a.prefix, a.directory, a.allowed_signers, a.principal, a.source_ref, a.expected_current, a.channel, a.expected_version))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, EOFError, subprocess.SubprocessError, tarfile.TarError):
        raise SystemExit("Private installation failed; inspect current status. No automatic promotion.")
