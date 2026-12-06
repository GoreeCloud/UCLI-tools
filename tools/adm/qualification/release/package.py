#!/usr/bin/env python3
"""Offline channel-scoped release packaging and detached-signature verification.

Trusted checkout, toolchain, local filesystem and separately provisioned
allowed-signers file required. Never installs, extracts a received package,
generates production keys, fetches modules, or publishes.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

TARGETS = ("linux-amd64", "linux-arm64", "android-arm64")
NAMESPACE = "goreecloud-cli-adm-release-v1"
STABLE_NAMESPACE = "goreecloud-cli-adm-stable-v1"
MANIFEST = "MANIFEST.json"
LIMIT = 128 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]


def namespace(channel):
    if channel == "development":
        return NAMESPACE
    if channel == "stable":
        return STABLE_NAMESPACE
    raise ValueError("unsupported release channel")


def command(*args, cwd=ROOT, env=None):
    # Historical standalone trees must be archived from repository root,
    # not the current module subdirectory.
    if args[:2] == ("git", "archive"):
        cwd = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=cwd, env=env, text=True).strip())
    return subprocess.check_output(args, cwd=cwd, env=env)


def bounded(path, limit=LIMIT):
    # A trusted private parent is a prerequisite; refuse final symlinks,
    # nonregular files and oversized input before reading.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size > limit:
            raise ValueError("unsafe or oversized input")
        data = f.read(limit + 1)
        if len(data) > limit or len(data) != s.st_size:
            raise ValueError("input changed or exceeded size limit")
        return data


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def write_new(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def archive(files):
    raw = io.BytesIO()
    with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, (data, mode) in sorted(files.items()):
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(data), mode, 0
                info.uid = info.gid = 0
                tar.addfile(info, io.BytesIO(data))
    return raw.getvalue()


def version_names(version, channel="development"):
    namespace(channel)
    base = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    if not isinstance(version, str) or not re.fullmatch(base + ("-dev" if channel == "development" else ""), version):
        raise ValueError("version does not match expected channel")
    prefix = "gc-adm-" + version + "-"
    return [prefix + target + ".tar.gz" for target in TARGETS] + [prefix + "source.tar.gz"]


def build(ref, output, channel="development", expected_version=None):
    namespace(channel)
    if channel == "stable" and expected_version is None:
        raise ValueError("explicit expected Stable version required")
    if expected_version is not None:
        version_names(expected_version, channel)
    if not re.fullmatch(r"[0-9a-f]{40}", ref):
        raise ValueError("exact full source commit required")
    if command("git", "rev-parse", ref + "^{commit}").decode().strip() != ref:
        raise ValueError("source commit mismatch")
    output = Path(output).absolute()
    if output.parent.resolve() != output.parent:
        raise ValueError("canonical output parent required")
    output.mkdir(mode=0o700, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="gcadm-package-") as tmp:
        src = Path(tmp)
        # Git archive from an explicitly reviewed immutable source, not a
        # potentially dirty working tree. Only regular files/directories.
        raw = command("git", "archive", "--format=tar", ref)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
            for m in tar:
                if not (m.isfile() or m.isdir()):
                    raise ValueError("unsupported source entry")
            tar.extractall(src, filter="data")
        m = re.search(r'^const version = "([^"]+)"$', (src / "main.go").read_text(), re.M)
        if not m:
            raise ValueError("source version not found")
        version = m.group(1)
        names = version_names(version, channel)
        if expected_version is not None and version != expected_version:
            raise ValueError("source version mismatch")
        env = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
                   GOFLAGS="", CGO_ENABLED="0", GOWORK="off", GOENV="off")
        toolchain = command("go", "version", cwd=src, env=env).decode().split()[2]
        goroot = Path(command("go", "env", "GOROOT", cwd=src, env=env).decode().strip())
        if command("go", "list", "-m", "all", cwd=src, env=env).strip() != b"github.com/GoreeCloud/CLI-ADM":
            raise ValueError("unexpected runtime dependency")
        notices = {"LICENSE": (bounded(src / "LICENSE"), 0o644),
                   "README.md": (bounded(src / "README.md"), 0o644),
                   "notices/Go-LICENSE": (bounded(goroot / "LICENSE"), 0o644),
                   "notices/Go-PATENTS": (bounded(goroot / "PATENTS"), 0o644)}
        # Retain vendor notices from the reviewed installed toolchain;
        # conservative superset, not a legal compliance certification.
        for root in sorted((goroot / "src/vendor").glob("golang.org/x/*")):
            if root.is_dir():
                for name in ("LICENSE", "PATENTS", "NOTICE"):
                    f = root / name
                    if f.is_file():
                        notices[f"notices/{root.name}-{name}"] = (bounded(f), 0o644)
        manifest = {"schema": 1, "project": "GoreeCloud/CLI-ADM", "channel": channel,
                    "version": version, "source_commit": ref, "go_toolchain": toolchain, "files": {}}
        for target, name in zip(TARGETS, names):
            osname, arch = target.split("-")
            binary = src / "gc-adm"
            command("go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-o", str(binary), ".", cwd=src, env=dict(env, GOOS=osname, GOARCH=arch))
            data = archive(dict(notices, **{"gc-adm": (bounded(binary), 0o755)}))
            write_new(output / name, data)
            manifest["files"][name] = {"sha256": digest(data), "bytes": len(data)}
        # Archive the exact committed source, without the generated binaries.
        data = gzip.compress(raw, compresslevel=9, mtime=0)
        write_new(output / names[-1], data)
        manifest["files"][names[-1]] = {"sha256": digest(data), "bytes": len(data)}
        write_new(output / MANIFEST, canonical(manifest))
    print(f"UNSIGNED {channel} packages built; detached owner signature required")


def verify(directory, allowed_signers, principal, expected_ref, selected_target=None, channel="development", expected_version=None):
    purpose = namespace(channel)
    if channel == "stable" and expected_version is None:
        raise ValueError("explicit expected Stable version required")
    if expected_version is not None:
        version_names(expected_version, channel)
    if selected_target is not None and selected_target not in TARGETS:
        raise ValueError("unsupported target")
    if not re.fullmatch(r"[0-9a-f]{40}", expected_ref):
        raise ValueError("expected source commit required")
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,128}", principal):
        raise ValueError("invalid expected principal")
    root = Path(directory).absolute()
    trust = Path(allowed_signers).absolute()
    if root.resolve(strict=True) != root or trust.parent.resolve(strict=True) != trust.parent:
        raise ValueError("canonical package and trust locations required")
    if root == trust.parent or root in trust.parents:
        raise ValueError("trust file must be independently provisioned outside package directory")
    raw = bounded(root / MANIFEST, 16384)
    signature = bounded(root / (MANIFEST + ".sig"), 16384)
    allowed = bounded(trust, 16384)
    # Verify immutable snapshots of exactly the bytes subsequently parsed.
    with tempfile.TemporaryDirectory(prefix="gcadm-verify-") as tmp:
        sig = Path(tmp) / "signature"
        signers = Path(tmp) / "allowed"
        write_new(sig, signature)
        write_new(signers, allowed)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers),
                            "-I", principal, "-n", purpose, "-s", str(sig)],
                           input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        if r.returncode:
            raise ValueError("signature not trusted")
    obj = json.loads(raw)
    if canonical(obj) != raw or set(obj) != {"schema", "project", "channel", "version", "source_commit", "go_toolchain", "files"}:
        raise ValueError("noncanonical or unknown manifest fields")
    if (type(obj["schema"]) is not int or obj["schema"] != 1 or obj["project"] != "GoreeCloud/CLI-ADM"
            or obj["channel"] != channel or obj["source_commit"] != expected_ref
            or not re.fullmatch(r"go[0-9]+\.[0-9]+(?:\.[0-9]+)?", obj["go_toolchain"])):
        raise ValueError("manifest scope mismatch")
    names = version_names(obj["version"], channel)
    if expected_version is not None and obj["version"] != expected_version:
        raise ValueError("manifest version mismatch")
    if not isinstance(obj["files"], dict) or set(obj["files"]) != set(names):
        raise ValueError("unexpected artifact names")
    selected_name = names[TARGETS.index(selected_target)] if selected_target else None
    selected = None
    for name in names:
        rec = obj["files"][name]
        if not isinstance(rec, dict) or set(rec) != {"sha256", "bytes"} or type(rec["bytes"]) is not int:
            raise ValueError("invalid artifact record")
        data = bounded(root / name)
        if rec != {"sha256": digest(data), "bytes": len(data)}:
            raise ValueError("artifact integrity mismatch")
        if name == selected_name:
            selected = data
    print(f"PASS signature, expected source commit, {channel} channel and all four package hashes")
    return obj, selected


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    b = sub.add_parser("build")
    b.add_argument("--source-ref", required=True)
    b.add_argument("--output", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--directory", required=True)
    v.add_argument("--allowed-signers", required=True)
    v.add_argument("--principal", required=True)
    v.add_argument("--source-ref", required=True)
    for subparser in (b, v):
        subparser.add_argument("--channel", choices=("development", "stable"), default="development")
        subparser.add_argument("--expected-version")
    a = p.parse_args()
    if a.action == "build":
        build(a.source_ref, a.output, a.channel, a.expected_version)
    else:
        verify(a.directory, a.allowed_signers, a.principal, a.source_ref, channel=a.channel, expected_version=a.expected_version)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, tarfile.TarError):
        raise SystemExit("Release qualification failed; inspect trusted local inputs. Do not promote.")
