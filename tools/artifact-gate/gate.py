#!/usr/bin/python3
"""Forced SSH command for one key: receive a build and run `ucli artifact publish`.

Accepts six fixed requests and nothing else. There is no shell, and no request
can name a path. Install it only as the command= of a restricted key.
"""
import datetime
import hashlib
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys

LIMIT = 64 * 1024 * 1024
KEEP_SECONDS = 24 * 3600
MAX_FILES = 6
NAME = r"([A-Za-z0-9][A-Za-z0-9._-]{0,199})"
# A space inside a product name arrives as %20, because a space separates the parts of a request.
SCOPE = r"(Android|Linux|Windows|MacOS|iOS|Web|Cross-Platform) ([A-Za-z0-9][A-Za-z0-9_-]*(?:%20[A-Za-z0-9_-]+)*)"
SHA = r"([0-9a-f]{64})"
REQUESTS = {
    "put": re.compile(rf"put {NAME} ([1-9][0-9]{{0,8}}) {SHA}"),
    "plan": re.compile(rf"plan {SCOPE} (?:{NAME}|-)"),
    "publish": re.compile(rf"publish {SCOPE} (?:{NAME}|-) {SHA}"),
    "status": re.compile(rf"status {SCOPE}"),
    "resolve": re.compile(rf"resolve {SCOPE}"),
    "version": re.compile(r"version"),
}


class Refused(Exception):
    pass


def folder(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise Refused("the incoming folder is not private")
    return path


def parse(text):
    kind = text.split(" ", 1)[0]
    found = REQUESTS[kind].fullmatch(text) if kind in REQUESTS else None
    if not found:
        raise Refused("request not allowed")
    return kind, found.groups()


def digest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        return hashlib.sha256(stream.read(LIMIT + 1)).hexdigest()


def put(incoming, name, size, sha, source):
    size = int(size)
    if size > LIMIT:
        raise Refused("file is over 64 MiB")
    now = datetime.datetime.now().timestamp()
    for old in incoming.iterdir():
        # Only files this gate stored are in here; unused ones go after a day.
        if stat.S_ISREG(old.lstat().st_mode) and now - old.lstat().st_mtime > KEEP_SECONDS:
            old.unlink()
    target = incoming / name
    if not target.exists() and len(list(incoming.iterdir())) >= MAX_FILES:
        raise Refused("too many waiting files")
    data = source.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha:
        raise Refused("received bytes do not match the size and SHA-256")
    if target.exists():
        if digest(target) != sha:
            raise Refused("a different file with this name is waiting")
        return
    part = incoming / f".part-{os.getpid()}"
    try:
        with os.fdopen(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(part, target)
    finally:
        part.unlink(missing_ok=True)


def command(kind, groups, incoming, config):
    """Return the fixed ucli arguments for a request."""
    platform, product = groups[0], groups[1].replace("%20", " ")
    arguments = [f"publish-{kind}" if kind != "publish" else kind, str(config), platform, product]
    if kind in ("plan", "publish"):
        arguments.append(str(incoming / groups[2]) if groups[2] else "-")
        if groups[2] and not (incoming / groups[2]).is_file():
            raise Refused("send the file first")
    if kind == "publish":
        arguments += [groups[3], "--apply"]
    if kind == "resolve":
        arguments.append("--apply")
    return arguments


def serve(text, home, source, output, run=subprocess.run):
    base = home / ".local/share/ucli-upload-gate"
    incoming = folder(folder(base) / "incoming")
    code, note = 1, ""
    try:
        kind, groups = parse(text)
        if kind == "version":
            output.write(b"artifact-gate 2\n")
            code = 0
        elif kind == "put":
            put(incoming, *groups, source)
            output.write(b'{"ok": true, "status": "received"}\n')
            code = 0
        else:
            arguments = command(kind, groups, incoming, home / ".config/ucli/artifact-publish.json")
            environment = {"HOME": str(home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
            result = run([str(home / ".local/bin/ucli"), "artifact", *arguments], env=environment, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1500, cwd=str(incoming))
            output.write(result.stdout + result.stderr)
            code = result.returncode
            if kind == "publish" and code == 0 and groups[2]:
                (incoming / groups[2]).unlink(missing_ok=True)
        note = text
    except Refused as error:
        output.write(f"refused: {error}\n".encode())
        note = "refused"
    except subprocess.TimeoutExpired:
        output.write(b"no answer in time; run status before anything else\n")
        note = text
    line = f"{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%dT%H:%M:%SZ} exit={code} {note}\n"
    with os.fdopen(os.open(base / "log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600), "a") as log:
        log.write(line)
    return code


def main():
    os.umask(0o077)
    signal.alarm(1800)
    text = os.environ.get("SSH_ORIGINAL_COMMAND", "")
    if len(sys.argv) != 1 or len(text) > 600:
        text = ""
    return serve(text, Path.home(), sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
