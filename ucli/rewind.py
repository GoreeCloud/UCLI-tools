"""Rewind: bounded, digest-bound recovery candidate review; no restoration."""
import hashlib
import hmac
import json
import os
import re
import stat

from . import manifest
from .files import regular, open_regular


def _load(path, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected exactly 64 hexadecimal digest characters")
    try:
        p, before = regular(path)
        if not 0 < before.st_size <= manifest.MAX or manifest.reparse(before):
            raise ValueError("invalid manifest")
        with open_regular(p, before) as stream:
            opened = os.fstat(stream.fileno())
            if (not os.path.samestat(before, opened) or before.st_size != opened.st_size
                    or not stat.S_ISREG(opened.st_mode) or manifest.reparse(opened)):
                raise ValueError("changed manifest")
            raw = stream.read(manifest.MAX + 1)
            after, final = os.fstat(stream.fileno()), p.lstat()
            if (len(raw) != opened.st_size or len(raw) > manifest.MAX
                    or manifest.identity(opened) != manifest.identity(after)
                    or manifest.identity(before) != manifest.identity(final)
                    or manifest.reparse(after) or manifest.reparse(final)
                    or not os.path.samestat(final, after)):
                raise ValueError("changed manifest")
    except (OSError, ValueError):
        raise ValueError("recovery manifest unavailable, unsafe or oversized") from None
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected.lower()):
        raise ValueError("recovery manifest digest mismatch")
    try:
        expected_entries = manifest.entries(json.loads(raw.decode("utf-8"),
                                           object_pairs_hook=manifest.unique_pairs))
    except (ValueError, RecursionError):
        raise ValueError("invalid recovery manifest") from None
    return expected_entries, digest


def review(root, manifest_path, expected_sha256):
    """Compare a staged tree to independently reviewed manifest bytes."""
    expected, digest = _load(manifest_path, expected_sha256)
    try:
        actual = manifest.entries(manifest.snapshot(root))
    except (OSError, ValueError, RecursionError):
        raise ValueError("recovery tree unavailable, unsafe or exceeds bounds") from None
    missing = len(expected.keys() - actual.keys())
    added = len(actual.keys() - expected.keys())
    changed = sum(expected[name] != actual[name] for name in expected.keys() & actual.keys())
    matches = not (missing or added or changed)
    status = "mismatch" if not matches else "empty-manifest" if not expected else "content-match"
    return {"schema_version": 1, "kind": "local-recovery-candidate-review",
            "status": status, "ok": status == "content-match",
            "manifest_sha256": digest, "expected_files": len(expected),
            "observed_files": len(actual), "missing_count": missing,
            "added_count": added, "changed_count": changed,
            "expected_bytes": sum(size for size, _ in expected.values()),
            "observed_bytes": sum(size for size, _ in actual.values()),
            "content_matches": matches, "restore_tested": False,
            "metadata_verified": False, "provenance_verified": False,
            "atomic_snapshot": False, "restore_authorized": False,
            "restore_performed": False}
