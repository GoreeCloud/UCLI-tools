"""Single-publisher Linux persistence for artifact rotation; no storage calls.

Provision an owner-only directory on a local filesystem with durable fsync and
one publisher host. All writers must cooperate with the same lock. This is not
a distributed lock, a credential, a remote adapter, or authority to rotate.
"""
from contextlib import contextmanager
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys

if sys.platform == "linux":
    import fcntl

from .artifact_retention import Plan, _scope, recheck
from .artifact_transaction import Recovery, UncertainTransaction


class PublisherJournal:
    """Delegatable lock/pending/begin/finish methods for a trusted adapter."""

    def __init__(self, root, platform, product):
        if sys.platform != "linux":
            raise NotImplementedError("publisher journal requires a Linux publisher host")
        _scope(platform, product)
        self.scope = (platform, product)
        self.root = Path(root)
        if not self.root.is_absolute():
            raise ValueError("absolute private publisher directory required")
        self.stem = f"{platform}.{product}"
        self._db = None

    @staticmethod
    def _private(st, *, directory=False):
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if (not kind(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077 or (not directory and st.st_nlink != 1)):
            raise ValueError("publisher journal path is not private")

    @contextmanager
    def lock(self, platform, product):
        if (platform, product) != self.scope or self._db is not None:
            raise ValueError("publisher scope mismatch or busy")
        root = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        lock = None
        db = None
        owns = False
        try:
            self._private(os.fstat(root), directory=True)
            lock = os.open(self.stem + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                           0o600, dir_fd=root)
            self._private(os.fstat(lock))
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise UncertainTransaction("publisher is busy") from exc
            owns = True
            # Resolve the database through the checked directory descriptor; provision a stable root.
            filename = self.stem + ".sqlite3"
            path = f"/proc/self/fd/{root}/{filename}"
            try:
                fd = os.open(filename, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=root)
                new = True
            except FileExistsError:
                fd = os.open(filename, os.O_RDWR | os.O_NOFOLLOW, dir_fd=root)
                new = False
            try:
                self._private(os.fstat(fd))
            finally:
                os.close(fd)
            db = sqlite3.connect(f"file:{path}?mode=rw", uri=True, timeout=0)
            mode = db.execute("PRAGMA journal_mode=DELETE").fetchone()
            if mode != ("delete",):
                raise UncertainTransaction("journal durability mode unavailable")
            db.execute("PRAGMA synchronous=EXTRA")
            if db.execute("PRAGMA synchronous").fetchone() != (3,):
                raise UncertainTransaction("journal fsync policy unavailable")
            if new:
                with db:
                    db.execute("CREATE TABLE journal (id INTEGER PRIMARY KEY CHECK (id=1), "
                               "platform TEXT NOT NULL, product TEXT NOT NULL, "
                               "pending TEXT, completed TEXT)")
                    db.execute("INSERT INTO journal VALUES (1,?,?,NULL,NULL)", self.scope)
                os.fsync(root)
            if db.execute("SELECT platform, product FROM journal").fetchall() != [self.scope]:
                raise UncertainTransaction("publisher journal scope unavailable")
            self._db = db
            yield
        finally:
            if owns:
                self._db = None
            try:
                if db is not None:
                    db.close()
            finally:
                if lock is not None:
                    os.close(lock)
                os.close(root)

    def _row(self):
        if self._db is None:
            raise ValueError("publisher journal must be locked")
        rows = self._db.execute("SELECT pending, completed FROM journal WHERE id=1").fetchall()
        if len(rows) != 1:
            raise UncertainTransaction("publisher journal state missing")
        return rows[0]

    def pending(self):
        return self._row()[0] is not None

    def begin(self, expected, recovery):
        if self.pending():
            raise UncertainTransaction("prior publication remains pending")
        if type(expected) is not Plan or (expected.platform, expected.product) != self.scope:
            raise ValueError("publisher intent scope mismatch")
        original = tuple(a for a in expected.retired + expected.retained if a != expected.incoming)
        recheck(expected, original, complete=True)
        if (type(recovery) is not tuple or len(recovery) != len(expected.retired)
                or any(type(r) is not Recovery or r.artifact != artifact
                       or not isinstance(r.receipt, str) or not r.receipt
                       or len(r.receipt) > 512 or not r.receipt.isprintable()
                       for r, artifact in zip(recovery, expected.retired))
                or len({r.receipt for r in recovery}) != len(recovery)):
            raise ValueError("missing or ambiguous recovery receipts")
        pending = json.dumps({"version": 1, "plan": asdict(expected),
                              "recovery": [asdict(r) for r in recovery]},
                             sort_keys=True, separators=(",", ":"))
        with self._db:
            changed = self._db.execute("UPDATE journal SET pending=? WHERE id=1 AND pending IS NULL",
                                       (pending,)).rowcount
            if changed != 1:
                raise UncertainTransaction("publisher journal did not accept intent")

    def inspect(self):
        """Return the persisted intent and latest completion for read-only review."""
        return tuple(json.loads(v) if v is not None else None for v in self._row())

    def changed(self):
        """Time of the last durable journal write."""
        self._row()
        return (self.root / (self.stem + ".sqlite3")).lstat().st_mtime

    def abandon(self, digest):
        """Clear an intent after the caller proved the live state is a safe earlier one."""
        current, _ = self._row()
        if current is None or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("closing requires pending intent and verified inventory digest")
        closed = json.dumps({"intent": json.loads(current), "abandoned_inventory_sha256": digest},
                            sort_keys=True, separators=(",", ":"))
        with self._db:
            changed = self._db.execute(
                "UPDATE journal SET pending=NULL, completed=? WHERE id=1 AND pending=?",
                (closed, current)).rowcount
            if changed != 1:
                raise UncertainTransaction("publisher journal did not close the intent")

    def finish(self, digest):
        current, _ = self._row()
        if current is None or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("completion requires pending intent and verified inventory digest")
        # Store completion and clear pending in a single durable DB transaction.
        completed = json.dumps({"intent": json.loads(current), "result_sha256": digest},
                               sort_keys=True, separators=(",", ":"))
        with self._db:
            changed = self._db.execute(
                "UPDATE journal SET pending=NULL, completed=? WHERE id=1 AND pending=?",
                (completed, current)).rowcount
            if changed != 1:
                raise UncertainTransaction("publisher journal did not accept completion")
