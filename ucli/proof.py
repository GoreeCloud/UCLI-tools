"""ProofEngine: bounded, local SHA-256 evidence. Not signature or authorization."""
import hashlib
import hmac
import os
import re
import stat
from .files import BYTE_LIMIT, regular, open_regular


def _fingerprint(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def _reparse(st):
    return bool(getattr(st, "st_file_attributes", 0) & 0x400)


def verify_file(path, expected_sha256):
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha256):
        raise ValueError("expected exactly 64 hexadecimal SHA-256 characters")
    expected = expected_sha256.lower()
    def receipt(status, observed=None, size=None):
        return {"schema_version": 1, "kind": "local-file-digest-verification",
                "algorithm": "sha256", "status": status, "ok": status == "match",
                "expected_sha256": expected, "observed_sha256": observed,
                "bytes": size, "provenance_verified": False,
                "authorization_granted": False, "atomic_snapshot": False}
    try:
        p, before = regular(path)
        if _reparse(before):
            return receipt("unreadable-or-unsafe")
        if before.st_size > BYTE_LIMIT:
            return receipt("size-limit")
        h = hashlib.sha256()
        total = 0
        with open_regular(p, before) as stream:
            opened = os.fstat(stream.fileno())
            # Windows pathname and descriptor timestamp sources can differ.
            # Compare identity/size across APIs and metadata within each API.
            if (not os.path.samestat(before, opened) or before.st_size != opened.st_size
                    or not stat.S_ISREG(opened.st_mode) or _reparse(opened)):
                return receipt("changed")
            while chunk := stream.read(min(65536, BYTE_LIMIT - total + 1)):
                total += len(chunk)
                if total > BYTE_LIMIT:
                    return receipt("size-limit")
                h.update(chunk)
            after = os.fstat(stream.fileno())
            if total != before.st_size or _fingerprint(after) != _fingerprint(opened) or _reparse(after):
                return receipt("changed")
            final_path = p.lstat()
            if (_fingerprint(final_path) != _fingerprint(before) or _reparse(final_path)
                    or not os.path.samestat(final_path, after)):
                return receipt("changed")
    except FileNotFoundError:
        return receipt("missing-or-changed")
    except (OSError, ValueError):
        return receipt("unreadable-or-unsafe")
    observed = h.hexdigest()
    return receipt("match" if hmac.compare_digest(observed, expected) else "mismatch",
                   observed, total)
