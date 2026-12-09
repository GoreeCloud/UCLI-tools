"""Read-only, privacy-minimized ZIP central-directory preflight."""
import io
import os
import re
import stat
import struct
import unicodedata
import zipfile

from .files import open_regular, regular
from .manifest import identity, reparse

MAX_INPUT = 8 * 1024 * 1024
MAX_MEMBERS = 2048
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_LOGICAL_BYTES = 128 * 1024 * 1024
MAX_RATIO = 200
MAX_DEPTH = 16
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])\Z")
INVALID_CHARS = frozenset('<>:"|?*\\')
METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}


def _safe_part(part):
    fold = unicodedata.normalize("NFKC", part).casefold()
    if not part or not fold or len(part.encode("utf-8")) > 255:
        return None
    for value in (part, fold):
        if (value in (".", "..") or value.endswith((" ", ".")) or "/" in value
                or any(c in INVALID_CHARS or unicodedata.category(c).startswith("C") for c in value)
                or DEVICE.fullmatch(value.split(".", 1)[0].rstrip(" ").upper())):
            return None
    return fold


def _parts(raw):
    if not raw or len(raw) > 1024 or raw.startswith("/"):
        return None
    parts = raw.removesuffix("/").split("/")
    if len(parts) > MAX_DEPTH:
        return None
    folds = tuple(_safe_part(part) for part in parts)
    return (parts, folds) if all(folds) else None


def _snapshot(path):
    try:
        p, expected = regular(path)
        if not 0 < expected.st_size <= MAX_INPUT:
            raise ValueError("ZIP input must be between 1 byte and 8 MiB")
        if reparse(expected):
            raise ValueError("ZIP input must not be a reparse point")
        with open_regular(p, expected) as f:
            opened = os.fstat(f.fileno())
            # Path and descriptor timestamps may differ on Windows; compare
            # identity and size across APIs, then compare like-with-like.
            if (not os.path.samestat(expected, opened)
                    or opened.st_size != expected.st_size or reparse(opened)):
                raise ValueError("ZIP input changed before inspection")
            raw = f.read(MAX_INPUT + 1)
            if len(raw) != opened.st_size or identity(os.fstat(f.fileno())) != identity(opened):
                raise ValueError("ZIP input changed during inspection")
        return raw
    except OSError:
        raise ValueError("ZIP input is unavailable") from None


def _audit(infos, physical_bytes):
    issues = set()
    nodes = {}
    files = directories = logical = compressed = 0
    if len(infos) > MAX_MEMBERS:
        return {"ok": False, "member_count": len(infos), "file_count": None,
                "directory_count": None, "declared_bytes": None,
                "declared_compressed_bytes": None, "findings": ["member-limit"]}
    for entry in infos:
        raw = entry.orig_filename
        directory = raw.endswith("/")
        directories += directory
        files += not directory
        logical += entry.file_size
        compressed += entry.compress_size
        parts = _parts(raw)
        if parts is None:
            issues.add("unsafe-path")
        else:
            originals, folds = parts
            for level in range(1, len(folds) + 1):
                key = folds[:level]
                name = tuple(originals[:level])
                leaf = level == len(folds)
                declared_dir = not leaf or directory
                if key in nodes:
                    previous, was_dir, explicit = nodes[key]
                    if name != previous:
                        issues.add("portable-name-collision")
                    if was_dir != declared_dir:
                        issues.add("file-directory-conflict")
                    if explicit and leaf:
                        issues.add("duplicate-entry")
                    if leaf:
                        nodes[key] = (previous, was_dir, True)
                else:
                    nodes[key] = (name, declared_dir, leaf)
        mode = stat.S_IFMT(entry.external_attr >> 16) if entry.create_system == 3 else 0
        if mode not in (0, stat.S_IFDIR if directory else stat.S_IFREG):
            issues.add("unsupported-file-type")
        if entry.external_attr & 0x10 and not directory:
            issues.add("file-directory-conflict")
        if entry.flag_bits & (0x01 | 0x40):
            issues.add("encrypted-entry")
        if entry.compress_type not in METHODS:
            issues.add("unsupported-compression")
        if entry.header_offset < 0 or entry.header_offset + 30 + entry.compress_size > physical_bytes:
            issues.add("inconsistent-size")
        if directory and entry.file_size != 0:
            issues.add("inconsistent-size")
        if entry.compress_type == zipfile.ZIP_STORED and entry.file_size != entry.compress_size:
            issues.add("inconsistent-size")
        if entry.file_size > MAX_MEMBER_BYTES:
            issues.add("member-size-limit")
        if entry.file_size > MAX_RATIO * max(1, entry.compress_size):
            issues.add("compression-ratio-limit")
    if logical > MAX_LOGICAL_BYTES:
        issues.add("total-size-limit")
    if compressed > physical_bytes:
        issues.add("inconsistent-size")
    return {"ok": not issues, "member_count": len(infos), "file_count": files,
            "directory_count": directories, "declared_bytes": logical,
            "declared_compressed_bytes": compressed, "findings": sorted(issues)}


def audit(path):
    raw = _snapshot(path)
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
            result = _audit(archive.infolist(), len(raw))
    except (zipfile.BadZipFile, UnicodeError, NotImplementedError, OverflowError, struct.error, ValueError):
        raise ValueError("invalid or unsupported ZIP directory metadata") from None
    return {"schema_version": 1, "kind": "ucli-zip-metadata-audit",
            "payload_verified": False, "extraction_authorized": False, **result}
