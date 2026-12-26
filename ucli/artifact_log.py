"""A shared Markdown log of uploads, one document for each month.

An entry is saved on this computer first and sent afterwards, so a lost
connection never loses one. A document is only replaced when it did not change
since it was read. Entries carry an ID, so sending one twice writes it once.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from . import headless

if os.name == "posix":
    import fcntl

ENTRY = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{16}(?:-stopped)?\.json")
TIME = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
MARK = "\n## Uploads, newest first\n"
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December")
LOCK_SECONDS = 60
ATTEMPTS = 3
DOCUMENT_LIMIT = 4 * 1024 * 1024
WAITING = 1000


def entry(value, at, plan, upload, removed, stopped=False):
    """Describe one finished change of a product folder."""
    return {"id": plan[:16] + ("-stopped" if stopped else ""), "at": at, "folder": f"{value.platform}/{value.product}",
            "upload": upload, "removed": removed}


def _line(item):
    order = f"build {item['build']}" if "build" in item else f"version {item['version']}"
    return f"`{item['name']}`, {order}, {item['bytes']:,} bytes, SHA-256 `{item['sha256']}`"


def _section(item):
    lines = [f"### {item['at'][:10]} {item['at'][11:16]} UTC — {item['folder']}", ""]
    if item["upload"]:
        lines.append("- Uploaded: " + _line(item["upload"]))
    lines += ["- Moved to Trash: " + _line(removed) for removed in item["removed"]]
    if item["id"].endswith("-stopped"):
        lines.append("- The upload that belonged to this change did not happen.")
    lines.append(f"- Entry: `{item['id']}`")
    return "\n".join(lines) + "\n"


def _new(month, now):
    title = f"{MONTHS[int(month[5:]) - 1]} {month[:4]}"
    return (f"# Artifact uploads — {title}\n\n"
            "`ucli artifact publish` writes this log. Times are UTC. Files in Trash can be restored while Trash keeps them.\n\n"
            "| Document control | Value |\n| --- | --- |\n| Internal document revision | rev.0 |\n"
            f"| External document version | 1.0.0 (first edition) |\n| Last edited | {now} |\n{MARK}")


def render(text, items, now):
    """Return the document with the missing items added at the top of its list."""
    missing = [item for item in items if f"- Entry: `{item['id']}`\n" not in text]
    if not missing:
        return text
    revision = re.findall(r"^\| Internal document revision \| rev\.([0-9]{1,9}) \|$", text, re.MULTILINE)
    edited = re.findall(r"^\| Last edited \| .* \|$", text, re.MULTILINE)
    if text.count(MARK) != 1 or len(revision) != 1 or len(edited) != 1:
        raise ValueError("upload log has an unexpected layout")
    head, tail = text.split(MARK)
    head = head.replace(f"| Internal document revision | rev.{revision[0]} |", f"| Internal document revision | rev.{int(revision[0]) + 1} |")
    head = head.replace(edited[0], f"| Last edited | {now} |")
    added = "\n".join(_section(item) for item in sorted(missing, key=lambda item: (item["at"], item["id"]), reverse=True))
    return head + MARK + "\n" + added + ("\n" + tail.lstrip("\n") if tail.strip() else "")


class UploadLog:
    """Entries waiting on this computer, and the documents they belong in."""

    def __init__(self, state, root, folder, helper):
        for path in (state, state / "waiting"):
            path.mkdir(mode=0o700, exist_ok=True)
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError("log folder must be private")
        self.state, self.waiting, self.folder, self.helper = state, state / "waiting", folder, helper
        self.path = f"{root}/{folder}"

    def _files(self):
        names = sorted(entry.name for entry in os.scandir(self.waiting) if ENTRY.fullmatch(entry.name))
        if len(names) > WAITING:
            raise ValueError("too many waiting log entries")
        return [self.waiting / name for name in names]

    def queue(self, item):
        if not TIME.fullmatch(item["at"]):
            raise ValueError("invalid log time")
        if any(path.name[17:-5] == item["id"] for path in self._files()):
            return
        name = item["at"].replace("-", "").replace(":", "") + f"-{item['id']}.json"
        part = self.waiting / f".{name}.part"
        part.unlink(missing_ok=True)
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(item, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.rename(part, self.waiting / name)
        folder = os.open(self.waiting, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)

    def entries(self):
        return [(path, headless.decode(headless.private(path, 65536))) for path in self._files()]

    @contextmanager
    def _lock(self):
        fd = os.open(self.state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            limit = time.monotonic() + LOCK_SECONDS
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= limit:
                        raise ValueError("upload log is busy") from None
                    time.sleep(0.2)
            yield
        finally:
            os.close(fd)

    def _write(self, month, items):
        path = f"{self.path}/{month}.md"
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        old, meta = "", None
        if f"{month}.md" in self.helper.names(self.path):
            data, meta = self.helper.read(path)
            old = data.decode("utf-8")
        new = render(old or _new(month, now), items, now)
        if new == old:
            return
        data = new.encode("utf-8")
        if len(data) > DOCUMENT_LIMIT:
            raise ValueError("upload log is too large")
        with tempfile.TemporaryDirectory(prefix="ucli-publish-") as work:
            source = Path(work) / "log"
            source.write_bytes(data)
            if meta is None:
                result = self.helper.transfer("upload", path, "--input", str(source), "--confirm-write", "--accept-nonatomic-create")
            else:
                result = self.helper.transfer("replace", path, "--input", str(source), "--backup", str(Path(work) / "backup"),
                                              "--expected-etag", meta["etag"], "--expected-id", meta["file_id"], "--confirm-write")
        if headless.decode(result).get("sha256") != hashlib.sha256(data).hexdigest():
            raise ValueError("upload log was not confirmed")

    def send(self):
        """Write waiting entries. Never raises: an entry that cannot be sent keeps waiting."""
        try:
            with self._lock():
                months = {}
                for path, item in self.entries():
                    months.setdefault(item["at"][:7], []).append((path, item))
                for month, rows in sorted(months.items()):
                    for attempt in range(ATTEMPTS):
                        try:
                            self._write(month, [item for _, item in rows])
                            break
                        except ValueError:
                            # The document may have changed meanwhile, or the write may have arrived. Read it again.
                            if attempt == ATTEMPTS - 1:
                                raise
                    for path, _ in rows:
                        path.unlink()
        except (ValueError, OSError, RuntimeError, KeyError, TypeError, RecursionError):
            pass
        left = len(self._files())
        return {"status": "waiting" if left else "written", "folder": self.folder, "waiting": left}
