"""Read-only admission check for an already reviewed, quiescent UCLI bundle."""
import hashlib
import json
import platform
import re
import sys
from pathlib import Path
from . import manifest
from .files import regular, open_regular
from .text import MAX

REQUIRED = {"SOURCE-COMMIT", "LICENSE", "ucli/__init__.py", "ucli/__main__.py",
            "ucli/cli.py", "tools/documentor/documentor/__main__.py", "tools/adm/gc-adm"}

def verify(root, approval, expected_sha256):
    """Verify bytes, not signatures, policy, executable behavior or authorization."""
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ValueError("expected independent approval SHA-256")
    if sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("bundle platform not qualified")
    try:
        p, st = regular(approval)
        if st.st_size > MAX:
            raise ValueError("approval exceeds limit")
        with open_regular(p, st) as stream:
            raw = stream.read(MAX + 1)
        if len(raw) > MAX or hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError("approval digest mismatch")
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=manifest.unique_pairs)
        if not isinstance(obj, dict) or set(obj) != {"schema_version", "kind", "platform", "source_commit", "payload"}:
            raise ValueError("invalid approval schema")
        if type(obj["schema_version"]) is not int or obj["schema_version"] != 1 or obj["kind"] != "ucli-fleet-bundle" or obj["platform"] != "linux-amd64":
            raise ValueError("unsupported approval schema or platform")
        commit = obj["source_commit"]
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise ValueError("invalid source commit")
        expected = manifest.entries(obj["payload"])
        if not REQUIRED <= expected.keys():
            raise ValueError("required bundle components missing")
        source = (commit + "\n").encode("ascii")
        if expected["SOURCE-COMMIT"] != (len(source), hashlib.sha256(source).hexdigest()):
            raise ValueError("source commit not bound to payload")
        actual = manifest.entries(manifest.snapshot(root))
    except (OSError, ValueError, RecursionError):
        # Do not echo private paths or JSON inputs.
        raise ValueError("bundle or approval refused") from None
    missing = len(expected.keys() - actual.keys())
    added = len(actual.keys() - expected.keys())
    changed = sum(expected[k] != actual[k] for k in expected.keys() & actual.keys())
    return {"schema_version": 1, "kind": "ucli-fleet-verification",
            "ok": not (missing or added or changed),
            "expected_files": len(expected), "actual_files": len(actual),
            "missing_count": missing, "added_count": added, "changed_count": changed,
            "provenance_verified": False, "activation_authorized": False,
            "remote_execution_allowed": False}
