"""SafeExec Linux private-workspace copy; never overwrites existing entries."""
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
from . import files, safeexec

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def _workspace(path):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise ValueError("workspace must be owner-controlled mode 0700")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _stat(fd, name):
    return os.stat(name, dir_fd=fd, follow_symlinks=False)


STAGE = re.compile(r"\.ucli-stage-[0-9a-f]{32}")
ENTRY_LIMIT = 4096


def _fingerprint(st):
    return safeexec._snapshot(st) + [st.st_uid, st.st_gid, st.st_nlink]


def _continuity_digest(plan_sha256, source, destination, parent):
    # Opaque local identity evidence, not a signature, credential or lease.
    payload = {"schema": 1, "domain": "goreecloud-safeexec-continuity-witness",
               "plan_sha256": plan_sha256.lower(),
               "source": _fingerprint(source), "destination": _fingerprint(destination),
               "workspace": safeexec._identity(parent)}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")).hexdigest()


def _lock_workspace(fd, exclusive):
    # Linux-only advisory inode lock on the already-open directory.
    # No persistent lock file, no blocking or retry, no remote lease claim.
    import fcntl
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        return True
    except BlockingIOError:
        return False


def _stages(fd):
    # Bound all entries, not just names matching the staging convention.
    result = {}
    with os.scandir(fd) as entries:
        for i, entry in enumerate(entries, 1):
            if i > ENTRY_LIMIT:
                raise ValueError("workspace inventory exceeds bound")
            if entry.name.startswith(".ucli-stage-"):
                if not STAGE.fullmatch(entry.name):
                    raise ValueError("unknown staging entry")
                info = _stat(fd, entry.name)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600
                        or info.st_nlink not in (1, 2)
                        or info.st_size > files.BYTE_LIMIT):
                    raise ValueError("unsafe staging entry")
                result[entry.name] = _fingerprint(info)
    return result


def _review_arguments(source, destination, expected_plan_sha256):
    if not isinstance(expected_plan_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_plan_sha256):
        raise ValueError("expected exactly 64 hexadecimal plan digest characters")
    if sys.platform != "linux":
        raise ValueError("reviewed copy currently supports Linux only")
    src, dst = safeexec._absolute(source), safeexec._absolute(destination)
    if (src.parent != dst.parent or src.parent == src.parent.parent or src == dst
            or not NAME.fullmatch(src.name) or not NAME.fullmatch(dst.name)):
        raise ValueError("source and destination must be distinct simple names in one private workspace")
    return src, dst


def copy_reviewed(source, destination, expected_plan_sha256, apply=False):
    src, dst = _review_arguments(source, destination, expected_plan_sha256)
    result = {"schema_version": 1, "kind": "safeexec-reviewed-local-copy",
              "ok": False, "status": "refused", "published": False,
              "durability_confirmed": False, "destination_readback_confirmed": False,
              "staging_cleanup_confirmed": True,
              "production_authorized": False, "remote_execution_allowed": False}
    directory = source_fd = stage_fd = None
    stage = None
    try:
        directory = _workspace(src.parent)
        if not _lock_workspace(directory, exclusive=apply):
            return dict(result, status="workspace-busy")
        if _stages(directory):
            return dict(result, status="unresolved-staging")
        current = safeexec.copy_plan(src, dst)
        if not hmac.compare_digest(current["plan_sha256"], expected_plan_sha256.lower()):
            return dict(result, status="plan-changed")
        plan = current["plan"]
        if safeexec._identity(os.fstat(directory)) != plan["destination_parent_identity"]:
            return dict(result, status="workspace-changed")
        source_fd = os.open(src.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        opened = os.fstat(source_fd)
        if not stat.S_ISREG(opened.st_mode) or safeexec._snapshot(opened) != plan["source_snapshot"]:
            return dict(result, status="source-changed")
        try:
            _stat(directory, dst.name)
        except FileNotFoundError:
            pass
        else:
            return dict(result, status="destination-exists")
        if _stages(directory):
            return dict(result, status="unresolved-staging")
        if not apply:
            return dict(result, ok=True, status="preview-matches")
        # Exclusive, private staging in the opened workspace. Do not publish
        # anything until the complete staged bytes match the reviewed digest.
        candidate = ".ucli-stage-" + secrets.token_hex(16)
        stage_fd = os.open(candidate, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        stage = candidate
        result["staging_cleanup_confirmed"] = False
        h = hashlib.sha256()
        total = 0
        while chunk := os.read(source_fd, min(65536, files.BYTE_LIMIT - total + 1)):
            total += len(chunk)
            if total > files.BYTE_LIMIT or total > plan["source_bytes"]:
                raise ValueError("source grew")
            h.update(chunk)
            view = memoryview(chunk)
            while view:
                n = os.write(stage_fd, view)
                if n <= 0:
                    raise OSError("short stage write")
                view = view[n:]
        if (total != plan["source_bytes"] or not hmac.compare_digest(h.hexdigest(), plan["source_sha256"])
                or safeexec._snapshot(os.fstat(source_fd)) != plan["source_snapshot"]
                or safeexec._snapshot(_stat(directory, src.name)) != plan["source_snapshot"]):
            raise ValueError("source changed")
        os.fchmod(stage_fd, 0o600)
        os.fsync(stage_fd)
        stage_before = os.fstat(stage_fd)
        # Independently reread staged bytes before publication.
        os.lseek(stage_fd, 0, os.SEEK_SET)
        verified = hashlib.sha256()
        size = 0
        while chunk := os.read(stage_fd, min(65536, files.BYTE_LIMIT - size + 1)):
            size += len(chunk)
            if size > files.BYTE_LIMIT or size > total:
                raise ValueError("stage grew")
            verified.update(chunk)
        if (size != total or not hmac.compare_digest(verified.hexdigest(), plan["source_sha256"])
                or safeexec._snapshot(os.fstat(stage_fd)) != safeexec._snapshot(stage_before)):
            raise ValueError("stage content changed")
        if (safeexec._identity(safeexec._no_links(src.parent)) != plan["destination_parent_identity"]
                or safeexec._identity(os.fstat(directory)) != plan["destination_parent_identity"]
                or safeexec._snapshot(_stat(directory, src.name)) != plan["source_snapshot"]
                or safeexec._snapshot(_stat(directory, stage)) != safeexec._snapshot(stage_before)):
            raise ValueError("workspace or stage changed")
        if _stages(directory) != {stage: _fingerprint(stage_before)}:
            raise ValueError("unexpected staging inventory before publication")
        # Atomic no-replace publication on a filesystem supporting hard links.
        os.link(stage, dst.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        result["published"] = True
        result["status"] = "published-unconfirmed"
        os.unlink(stage, dir_fd=directory)
        stage = None
        result["staging_cleanup_confirmed"] = True
        os.fsync(directory)
        # Confirm the published name, private permissions, single link and
        # exact staged bytes after publication. A failed observation is not
        # permission to delete or retry an already published destination.
        final_before = os.fstat(stage_fd)
        if (not stat.S_ISREG(final_before.st_mode)
                or final_before.st_uid != os.geteuid()
                or stat.S_IMODE(final_before.st_mode) != 0o600
                or final_before.st_nlink != 1 or final_before.st_size != total
                or safeexec._snapshot(_stat(directory, dst.name)) != safeexec._snapshot(final_before)):
            raise ValueError("published destination changed")
        os.lseek(stage_fd, 0, os.SEEK_SET)
        final_hash = hashlib.sha256()
        final_size = 0
        while chunk := os.read(stage_fd, min(65536, files.BYTE_LIMIT - final_size + 1)):
            final_size += len(chunk)
            if final_size > total:
                raise ValueError("published destination grew")
            final_hash.update(chunk)
        final_after = os.fstat(stage_fd)
        if (final_size != total or not hmac.compare_digest(final_hash.hexdigest(), plan["source_sha256"])
                or safeexec._snapshot(final_after) != safeexec._snapshot(final_before)
                or final_after.st_nlink != 1
                or safeexec._snapshot(_stat(directory, dst.name)) != safeexec._snapshot(final_after)
                or safeexec._identity(safeexec._no_links(src.parent)) != plan["destination_parent_identity"]
                or safeexec._identity(os.fstat(directory)) != plan["destination_parent_identity"]):
            raise ValueError("published destination readback changed")
        # Metadata timestamps may not advance on same-size rapid rewrites.
        # Independently rehash the original open source after publication.
        os.lseek(source_fd, 0, os.SEEK_SET)
        source_readback = hashlib.sha256()
        source_size = 0
        while chunk := os.read(source_fd, min(65536, files.BYTE_LIMIT - source_size + 1)):
            source_size += len(chunk)
            if source_size > total:
                raise ValueError("source grew after publication")
            source_readback.update(chunk)
        if (source_size != total
                or not hmac.compare_digest(source_readback.hexdigest(), plan["source_sha256"])):
            raise ValueError("source content changed after publication")
        if (_stages(directory)
                or _fingerprint(os.fstat(source_fd)) != _fingerprint(opened)
                or _fingerprint(_stat(directory, src.name)) != _fingerprint(opened)):
            raise ValueError("unresolved staging or source changed after publication")
        witness = _continuity_digest(current["plan_sha256"], opened, final_after,
                                     os.fstat(directory))
        result.update(ok=True, status="copied", durability_confirmed=True,
                      destination_readback_confirmed=True, bytes=total, sha256=plan["source_sha256"],
                      continuity_witness_sha256=witness)
    except (OSError, ValueError):
        # Never delete the destination, including after a durability failure.
        if not result["published"]:
            result["status"] = "refused-or-interrupted"
    finally:
        if stage is not None and stage_fd is not None and directory is not None:
            try:
                if os.path.samestat(os.fstat(stage_fd), _stat(directory, stage)):
                    os.unlink(stage, dir_fd=directory)
                    result["staging_cleanup_confirmed"] = True
            except OSError:
                pass
        for fd in (stage_fd, source_fd, directory):
            if fd is not None:
                os.close(fd)
    return result
