"""Find likely credentials in the full history of a local Git repository.

Runs only fixed read-only Git plumbing. No network, hooks, filters, personal
Git settings or checkout. Reports where a match is, never its value.
"""
import contextlib
import hashlib
import os
import re
import stat
import subprocess
import sys
import threading
from pathlib import Path

from .treecheck import SCAN_FILE, SHOWN, secret_matches

GIT = "/usr/bin/git"
MAX_OBJECTS = 500_000
MAX_BYTES = 2 * 1024 * 1024 * 1024
MAX_FINDINGS = 20_000
TIMEOUT = 1800
OBJECT = re.compile(rb"[0-9a-f]{40}(?:[0-9a-f]{24})?")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
       "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none"}


def _git_dir(path):
    if sys.platform != "linux":
        raise ValueError("repository history checks support Linux only")
    root = Path(path)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("expected a real repository folder")
    place = root / ".git"
    if os.path.lexists(place):
        if not stat.S_ISDIR(place.lstat().st_mode):
            raise ValueError("linked worktree or submodule; use the main repository folder")
    else:
        place = root
    place = place.resolve(strict=True)
    if not (place / "HEAD").is_file() or not (place / "objects").is_dir():
        raise ValueError("not a Git repository")
    # An explicit --git-dir skips Git's own ownership check, so do it here.
    if any(item.stat().st_uid != os.getuid() for item in (place, place / "objects")):
        raise ValueError("repository belongs to another user")
    if (place / "shallow").exists():
        raise ValueError("shallow clone; history is incomplete")
    if any((place / "objects" / "pack").glob("*.promisor")):
        raise ValueError("partial clone; some objects are missing")
    return place


@contextlib.contextmanager
def _git(place, *args, feed=False):
    process = subprocess.Popen([GIT, "--no-pager", "-c", "protocol.allow=never", "--git-dir", str(place), *args],
                               env=ENV, cwd="/", stdin=subprocess.PIPE if feed else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    timer = threading.Timer(TIMEOUT, process.kill)
    timer.start()
    try:
        yield process
        if feed:
            process.stdin.close()
        if process.stdout.read(1) or process.wait():
            raise ValueError("Git could not read the complete history")
    finally:
        timer.cancel()
        process.kill()
        for pipe in (process.stdin, process.stdout):
            if pipe:
                with contextlib.suppress(OSError):
                    pipe.close()
        process.wait()


def _objects(place):
    """Object ID to first known path, newest history first."""
    found = {}
    with _git(place, "rev-list", "--objects", "--all") as process:
        for row in process.stdout:
            name, _, path = row.rstrip(b"\n").partition(b" ")
            if not OBJECT.fullmatch(name):
                raise ValueError("unexpected Git output")
            found.setdefault(name, path.decode("utf-8", errors="replace"))
            if len(found) > MAX_OBJECTS:
                raise ValueError("repository exceeds 500000 objects")
    if not found:
        raise ValueError("repository has no commits")
    return found


def _current(place):
    with _git(place, "ls-tree", "-r", "-z", "--full-tree", "HEAD") as process:
        return {row.split(b"\t", 1)[0].split(b" ")[2] for row in process.stdout.read().split(b"\0") if row}


def _reply(process, name):
    process.stdin.write(name + b"\n")
    process.stdin.flush()
    head = process.stdout.readline(200).split()
    if len(head) != 3 or head[0] != name or not head[2].isdigit():
        raise ValueError("Git could not read the complete history")
    return head[1], int(head[2])


def secret_history(path):
    """Scan every file version and commit message reachable from a branch, tag or other ref."""
    place = _git_dir(path)
    objects = _objects(place)
    try:
        current = _current(place)
    except ValueError:
        current = None  # HEAD names a branch with no commits, as in some bare copies.
    counts = dict(commits=0, file_versions_scanned=0, binary_versions_skipped=0, large_versions_skipped=0)
    groups, used = {}, 0
    try:
        with _git(place, "cat-file", "--batch-check", feed=True) as sizes, \
                _git(place, "cat-file", "--batch", feed=True) as contents:
            for name, file in objects.items():
                kind, size = _reply(sizes, name)
                if kind == b"tree":
                    continue
                if size > SCAN_FILE:
                    counts["large_versions_skipped"] += 1
                    continue
                used += size
                if used > MAX_BYTES:
                    raise ValueError("repository exceeds 2 GiB scan budget")
                if _reply(contents, name) != (kind, size):
                    raise ValueError("object changed during scan")
                data = contents.stdout.read(size + 1)
                if len(data) != size + 1:
                    raise ValueError("Git could not read the complete history")
                data = data[:-1]
                if kind == b"blob":
                    if b"\0" in data:
                        counts["binary_versions_skipped"] += 1
                        continue
                    counts["file_versions_scanned"] += 1
                else:
                    counts["commits"] += kind == b"commit"
                    file = None
                for secret, certainty, line, value in secret_matches(data.decode("utf-8", errors="replace")):
                    key = (certainty, file or "", secret, hashlib.sha256(value.encode("utf-8")).digest())
                    row = groups.get(key)
                    if row is None:
                        if len(groups) >= MAX_FINDINGS:
                            raise ValueError("more than 20000 different findings")
                        row = groups[key] = {"file": file, "line": line, "kind": secret, "certainty": certainty,
                                             "object": name.decode(), "versions": set(), "in_current_files": False}
                    row["versions"].add(name)
                    if current is None:
                        row["in_current_files"] = None
                    elif name in current:
                        row["in_current_files"] = True
    except BrokenPipeError:
        raise ValueError("Git could not read the complete history") from None
    rows = [{**row, "versions": len(row["versions"])} for _, row in sorted(groups.items(), key=lambda item: item[0])]
    likely = sum(row["certainty"] == "likely" for row in rows)
    return {"ok": not rows and not counts["large_versions_skipped"], "findings_total": len(rows),
            "likely_total": likely, "possible_total": len(rows) - likely, "findings": rows[:SHOWN], **counts,
            "unreachable_objects_scanned": False}
