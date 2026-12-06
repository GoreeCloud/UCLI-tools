"""Offline validation of a caller-supplied CI evidence record, not attestation."""
import json
import re
import os
from .files import regular, open_regular

_SHA = re.compile(r"[0-9a-f]{40}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:/()\[\]-]{0,99}")
_RUN = re.compile(r"[1-9][0-9]{0,19}")
MAX_CHECKS = 100
MAX_BYTES = 256 * 1024

def _reject():
    raise ValueError("invalid, incomplete, stale or unsuccessful evidence record")

def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            _reject()
        obj[key] = value
    return obj

def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None

def check(path, expected_commit, required_checks):
    """Check exact source binding and required named successes supplied by reviewer."""
    try:
        _required(expected_commit, required_checks)
        p, initial = regular(path)
        if initial.st_size > MAX_BYTES:
            _reject()
        with open_regular(p, initial) as stream:
            before = os.fstat(stream.fileno())
            if before.st_size != initial.st_size or before.st_size > MAX_BYTES:
                _reject()
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (len(raw) > MAX_BYTES or len(raw) != before.st_size or
                after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns):
            _reject()
        return validate_bytes(raw, expected_commit, required_checks)
    except (OSError, ValueError, TypeError, RecursionError):
        _reject()

def validate_bytes(raw, expected_commit, required_checks):
    """Pure bounded UTF-8 validation. No file, network or credential access."""
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        _reject()
    try:
        return validate_record(raw.decode("utf-8"), expected_commit, required_checks)
    except UnicodeError:
        _reject()

def _required(expected_commit, required_checks):
    if type(required_checks) is not str or not _matches(_SHA, expected_commit) or len(required_checks) > 10100:
        _reject()
    required = required_checks.split(",")
    if not 1 <= len(required) <= MAX_CHECKS or any(not _matches(_NAME, n) for n in required) or len(set(required)) != len(required):
        _reject()
    return required

def validate_record(raw, expected_commit, required_checks):
    """Pure text validation; enforce the same UTF-8 byte budget."""
    required = _required(expected_commit, required_checks)
    if type(raw) is not str or len(raw) > MAX_BYTES:
        _reject()
    try:
        if len(raw.encode("utf-8")) > MAX_BYTES:
            _reject()
        obj = json.loads(raw, object_pairs_hook=_unique, parse_constant=lambda _: _reject())
    except (ValueError, RecursionError):
        _reject()
    if type(obj) is not dict or set(obj) != {"schema_version", "source_sha", "checks"}:
        _reject()
    if type(obj["schema_version"]) is not int or obj["schema_version"] != 1 or obj["source_sha"] != expected_commit:
        _reject()
    checks = obj["checks"]
    if type(checks) is not list or not 1 <= len(checks) <= MAX_CHECKS:
        _reject()
    found = {}
    for row in checks:
        if type(row) is not dict or set(row) != {"name", "source_sha", "status", "run_id"}:
            _reject()
        name = row["name"]
        if not _matches(_NAME, name) or name in found or row["source_sha"] != expected_commit or not _matches(_RUN, row["run_id"]):
            _reject()
        status = row["status"]
        if type(status) is not str or status not in ("success", "failure", "skipped", "cancelled", "pending", "neutral", "timed_out"):
            _reject()
        found[name] = status
    if any(found.get(name) != "success" for name in required):
        _reject()
    return {"schema_version": 1, "record_valid": True, "required_checks_successful": len(required),
            "recorded_checks": len(found), "provider_verified": False, "release_authorized": False}
