"""Owner-local workspace, bounded file I/O and revision-checked atomic writes."""
import contextlib
import fcntl
import hashlib
import os
import secrets
import stat
from pathlib import PurePosixPath
from . import formats, history
from .formats import DocumentError

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_dir(fd):
    s = os.fstat(fd)
    if s.st_uid != os.geteuid() or s.st_mode & 0o022:
        raise DocumentError("workspace directories must be owner-controlled and not group/world writable")


class Workspace:
    def __init__(self, root, history_enabled=False, history_key=None):
        if history_key is not None:
            from .history_crypto import cipher
            cipher(history_key)
        self.history_key=history_key
        self.history_enabled = history_enabled or history_key is not None
        self.fd = os.open(root, DIR_FLAGS)
        try:
            check_dir(self.fd)
        except BaseException:
            os.close(self.fd)
            raise

    def close(self):
        os.close(self.fd)

    @contextlib.contextmanager
    def lock(self, exclusive=False):
        fcntl.flock(self.fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    @contextlib.contextmanager
    def parent(self, path):
        if not isinstance(path, str) or len(path) > 1024 or "\\" in path or "\x00" in path:
            raise DocumentError("invalid relative path")
        parts = path.split("/")
        if any(not p or p.startswith(".") for p in parts):
            raise DocumentError("absolute, hidden and traversal paths are forbidden")
        ext = PurePosixPath(path).suffix.lower()
        if ext not in formats.EXPORTS:
            raise DocumentError("unsupported file extension")
        fd = os.dup(self.fd)
        try:
            for p in parts[:-1]:
                child = os.open(p, DIR_FLAGS, dir_fd=fd)
                os.close(fd)
                fd = child
                check_dir(fd)
            yield fd, parts[-1], ext
        finally:
            os.close(fd)

    @staticmethod
    def raw(fd, name):
        f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as stream:
            s = os.fstat(stream.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_nlink != 1 or s.st_mode & 0o022:
                raise DocumentError("only owner-controlled single-link regular files are allowed")
            if s.st_size > formats.MAX_FILE:
                raise DocumentError("file exceeds size limit")
            data = stream.read(formats.MAX_FILE + 1)
            if len(data) > formats.MAX_FILE:
                raise DocumentError("file exceeds size limit")
            return data

    @staticmethod
    def write(fd, name, data, replace=False):
        if len(data) > formats.MAX_FILE:
            raise DocumentError("output exceeds file limit")
        temp = ".documentor-" + secrets.token_hex(16)
        f = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            with os.fdopen(f, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
            else:
                # link is an atomic create-if-absent, without clobbering a file.
                os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            os.fsync(fd)
        finally:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.fsync(fd)

    def create(self, path, text, managed=False):
        with self.lock(True), self.parent(path) as (fd, name, ext):
            if ext not in formats.EDITABLE and not (managed and ext in formats.MANAGED_ONLY):
                raise DocumentError("use export for export-only formats or explicit managed creation")
            if managed:
                if ext in formats.MANAGED_ONLY:
                    from .structured_managed import render
                else:
                    from .office_managed import render
                data = render(ext,text)
            else:
                data = formats.render(ext, text)
            self.write(fd, name, data)
            return {"path": path, "revision": digest(data), "bytes": len(data)}

    def create_template(self, path, template, values):
        from .templates import render
        if PurePosixPath(path).suffix.lower() != ".md":
            raise DocumentError("templates create authoritative Markdown only")
        return self.create(path, render(template, values))

    def read(self, path):
        with self.lock(), self.parent(path) as (fd, name, ext):
            raw = self.raw(fd, name)
            text, editable = formats.read(ext, raw)
            return {"path": path, "revision": digest(raw), "text": text, "editable": editable}

    def edit(self, path, expected, transform, dry_run=False):
        with self.lock(True), self.parent(path) as (fd, name, ext):
            raw = self.raw(fd, name)
            if digest(raw) != expected:
                raise DocumentError("revision conflict; read the current document and retry")
            text, editable = formats.read(ext, raw)
            if not editable:
                raise DocumentError("imported office document is read-only; export to a new file")
            plain = ext in formats.PLAIN
            changed = (formats.validate_plain if plain else formats.validate_text)(transform(text))
            if changed==text:
                data=raw
            elif plain:
                data=changed.encode("utf-8")
            elif ext in formats.MANAGED_ONLY:
                from .structured_managed import render
                data=render(ext,changed)
            elif ext in (".docx",".odt"):
                from .office_managed import source,render
                data=render(ext,changed) if source(ext,formats.archive(raw)) is not None else formats.render(ext,changed)
            else:
                data=formats.render(ext,changed)
            result = {"path": path, "previous_revision": expected, "revision": digest(data), "changed": data != raw, "dry_run": dry_run}
            if plain and formats.line_endings(changed) == "mixed" != formats.line_endings(text):
                result["introduces_mixed_line_endings"] = True
            if not dry_run and data != raw:
                # Cooperating clients are serialized; recheck immediately before replace.
                if digest(self.raw(fd, name)) != expected:
                    raise DocumentError("revision conflict before write")
                if self.history_enabled:
                    result["snapshot_revision"] = history.save(self, path, raw)
                if digest(self.raw(fd, name)) != expected:
                    raise DocumentError("revision conflict before write")
                self.write(fd, name, data, replace=True)
            return result

    def replace(self, path, expected, old, new, dry_run=False):
        if not isinstance(old, str) or not old or not isinstance(new, str):
            raise DocumentError("replacement requires a nonempty old string and a new string")
        return self.edit(path, expected, lambda text: formats.replace_once(text, old, new), dry_run)

    def append(self, path, expected, text, dry_run=False):
        formats.validate_plain(text, limit=formats.MAX_TEXT)
        return self.edit(path, expected, lambda current: current + text, dry_run)

    def patch(self, path, expected, edits, dry_run=False):
        if not isinstance(edits, list) or not 1 <= len(edits) <= 32:
            raise DocumentError("patch requires 1–32 sequential replacements")
        for edit in edits:
            if (not isinstance(edit, dict) or set(edit) != {"old", "new"}
                    or not isinstance(edit["old"], str) or not edit["old"]
                    or not isinstance(edit["new"], str)):
                raise DocumentError("each patch edit requires nonempty old and string new")
            formats.validate_plain(edit["old"], limit=formats.MAX_TEXT)
            formats.validate_plain(edit["new"], limit=formats.MAX_TEXT)
        def change(text):
            for i, edit in enumerate(edits, 1):
                text = formats.validate_plain(formats.replace_once(text, edit["old"], edit["new"], f"patch edit {i}"))
            return text
        return self.edit(path, expected, change, dry_run)

    def revisions(self, path):
        if not self.history_enabled:
            raise DocumentError("history is not enabled for this session")
        with self.lock(), self.parent(path) as (fd, name, ext):
            if ext not in formats.EDITABLE | formats.MANAGED_ONLY:
                raise DocumentError("history supports editable formats only")
            if ext in formats.MANAGED_ONLY:
                formats.read(ext,self.raw(fd,name))
            return {"path": path, "revision": digest(self.raw(fd, name)),
                    "snapshots": history.list_for(self, path)}

    def restore(self, path, expected, revision, dry_run=False):
        if not self.history_enabled:
            raise DocumentError("history is not enabled for this session")
        with self.lock(True), self.parent(path) as (fd, name, ext):
            current = self.raw(fd, name)
            if digest(current) != expected:
                raise DocumentError("revision conflict; read the current document and retry")
            if not formats.read(ext, current)[1]:
                raise DocumentError("current imported office document is read-only")
            raw = history.load(self, path, revision)
            if not formats.read(ext, raw)[1]:
                raise DocumentError("snapshot format is not safely editable")
            result = {"path":path, "previous_revision":expected, "revision":revision,
                      "changed":raw != current, "dry_run":dry_run}
            if not dry_run and raw != current:
                result["snapshot_revision"] = history.save(self, path, current)
                if digest(self.raw(fd, name)) != expected:
                    raise DocumentError("revision conflict before restore")
                self.write(fd, name, raw, replace=True)
                if digest(self.raw(fd, name)) != revision:
                    raise DocumentError("restore readback failed; inspect current state")
            return result

    def export(self, source, target, expected, rich=False, managed=False, language=None):
        if rich and managed:
            raise DocumentError("choose rich derivative or managed Office, not both")
        with self.lock(True):
            with self.parent(source) as (fd, name, ext):
                raw = self.raw(fd, name)
                if digest(raw) != expected:
                    raise DocumentError("source revision conflict")
                text, editable = formats.read(ext, raw)
                source_ext=ext
                if (rich or managed) and not editable:
                    raise DocumentError("managed/rich export requires authoritative source")
            with self.parent(target) as (fd, name, ext):
                if ext in formats.MANAGED_ONLY and source_ext not in (".md",".txt",ext):
                    raise DocumentError("structured Office export requires JSON in a Markdown/text source")
                if language is not None and (ext not in (".html",".epub") or managed or rich):
                    raise DocumentError("language metadata supported only for HTML/EPUB")
                if managed:
                    if ext in formats.MANAGED_ONLY:
                        from .structured_managed import render
                    else:
                        if source_ext!=".md":
                            raise DocumentError("managed rich Office requires authoritative Markdown")
                        from .office_managed import render
                    data=render(ext,text)
                elif rich:
                    if source_ext!=".md":
                        raise DocumentError("rich Office export requires authoritative Markdown")
                    from .office_rich import render
                    data = render(ext, text)
                else:
                    data = formats.render(ext, text, language=language)
                self.write(fd, name, data)
                return {"path": target, "source_revision": expected, "revision": digest(data), "bytes": len(data)}
