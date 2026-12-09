"""Bounded owner-local review of first-party capability-gap records.

This checks record structure and policy completeness, not the truth of claims,
the existence of referenced work, or authorization to act.
"""
import hashlib
import json
import os
import re

from .files import open_regular, regular
from .manifest import identity, reparse

MAX_BYTES = 256 * 1024
MAX_RECORDS = 128
MAX_TEXT = 512
MAX_ITEMS = 8
SHA = re.compile(r"[0-9a-f]{64}")
GAP_ID = re.compile(r"GC-[A-Z0-9]+(?:-[A-Z0-9]+)*")
WORK_REF = re.compile(
    r"(?:github:GoreeCloud/[A-Za-z0-9_.-]+#[1-9][0-9]{0,11}"
    r"|commit:GoreeCloud/[A-Za-z0-9_.-]+@[0-9a-f]{40}"
    r"|vikunja:[1-9][0-9]{0,11}"
    r"|plane:[A-Z][A-Z0-9_]{0,31}-[1-9][0-9]{0,11})"
)
STATUSES = ("open", "in-progress", "blocked", "verified")
MIPS = frozenset(("ui", "mesh", "identity", "open-sync", "wardveil", "goreeshield"))
MIPS_STATES = ("pending", "not-applicable", "evidence-recorded")
FALLBACK_TIERS = ("self-hosted-open-source", "open-source", "proprietary")
FIELDS = {
    "gap_id", "owner", "requirement", "impact", "evidence", "acceptance",
    "dependencies", "status", "work_refs", "blocker", "fallback",
    "completion_evidence", "mips",
}


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("unsupported JSON constant")


def _read(path, expected):
    if not isinstance(expected, str) or not SHA.fullmatch(expected):
        raise ValueError("expected a lowercase SHA-256 digest")
    try:
        p, before = regular(path)
        if not 0 < before.st_size <= MAX_BYTES or reparse(before):
            raise ValueError("invalid record file")
        with open_regular(p, before) as stream:
            opened = os.fstat(stream.fileno())
            if (not os.path.samestat(before, opened)
                    or before.st_size != opened.st_size or reparse(opened)):
                raise ValueError("record file changed")
            raw = stream.read(MAX_BYTES + 1)
            if (len(raw) != opened.st_size or len(raw) > MAX_BYTES
                    or identity(os.fstat(stream.fileno())) != identity(opened)):
                raise ValueError("record file changed")
    except (OSError, ValueError):
        raise ValueError("record file unavailable, unsafe or oversized") from None
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("record digest mismatch")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_constant)
    except (ValueError, RecursionError):
        raise ValueError("invalid record JSON") from None


def _text(value):
    return (isinstance(value, str) and 0 < len(value) <= MAX_TEXT
            and value == value.strip() and value.isprintable())


def _items(value, required=False, pattern=None):
    if not isinstance(value, list) or not int(required) <= len(value) <= MAX_ITEMS:
        return False
    if not all(_text(item) and (pattern is None or pattern.fullmatch(item))
               for item in value):
        return False
    return len({item.casefold() for item in value}) == len(value)


def _record_errors(row):
    if not isinstance(row, dict) or set(row) != FIELDS:
        return ["invalid-record-fields"]
    errors = []
    if not (_text(row["gap_id"]) and len(row["gap_id"]) <= 96
            and GAP_ID.fullmatch(row["gap_id"])):
        errors.append("invalid-gap-id")
    for field in ("owner", "requirement", "impact"):
        if not _text(row[field]):
            errors.append("invalid-" + field)
    for field in ("evidence", "acceptance", "dependencies", "completion_evidence"):
        if not _items(row[field], required=field in ("evidence", "acceptance")):
            errors.append("invalid-" + field.replace("_", "-"))
    if row["status"] not in STATUSES:
        errors.append("invalid-status")
    if not _items(row["work_refs"], pattern=WORK_REF):
        errors.append("invalid-work-refs")
    if row["blocker"] is not None and not _text(row["blocker"]):
        errors.append("invalid-blocker")
    fallback = row["fallback"]
    if fallback is not None and not (
        isinstance(fallback, dict) and set(fallback) == {"tier", "reason", "review_trigger"}
        and fallback["tier"] in FALLBACK_TIERS
        and _text(fallback["reason"]) and _text(fallback["review_trigger"])
    ):
        errors.append("invalid-fallback")
    mips = row["mips"]
    if not (isinstance(mips, dict) and set(mips) == MIPS
            and all(value in MIPS_STATES for value in mips.values())):
        errors.append("invalid-mips")
    return errors


def review(path, expected_sha256):
    """Return fixed finding codes and row numbers, never record contents."""
    return review_model(_read(path, expected_sha256))


def review_model(model):
    """Review a single already-loaded snapshot without a second file read."""
    if (not isinstance(model, dict) or set(model) != {"schema_version", "gaps"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or not isinstance(model["gaps"], list) or len(model["gaps"]) > MAX_RECORDS):
        raise ValueError("invalid gap review schema or record limit")
    counts = dict.fromkeys(STATUSES, 0)
    findings = []
    ids, requirements = set(), set()
    for number, row in enumerate(model["gaps"], 1):
        errors = _record_errors(row)
        if not errors:
            counts[row["status"]] += 1
            gap_id = row["gap_id"]
            requirement = (row["owner"].casefold(), row["requirement"].casefold())
            if gap_id in ids:
                errors.append("duplicate-gap-id")
            if requirement in requirements:
                errors.append("duplicate-owner-requirement")
            ids.add(gap_id)
            requirements.add(requirement)
            if not row["work_refs"]:
                errors.append("remediation-untracked")
            if row["status"] == "blocked" and row["blocker"] is None:
                errors.append("blocker-missing")
            if row["status"] == "verified":
                if not row["completion_evidence"]:
                    errors.append("completion-evidence-missing")
                if row["blocker"] is not None:
                    errors.append("unresolved-blocker")
                if "pending" in row["mips"].values():
                    errors.append("mips-review-pending")
        if errors:
            findings.append({"record": number, "codes": sorted(errors)})
    return {
        "schema_version": 1,
        "kind": "local-gap-record-review",
        "ok": not findings,
        "record_count": len(model["gaps"]),
        "claimed_status_counts": counts,
        "findings": findings,
        "claims_verified": False,
        "remote_execution_allowed": False,
        "production_authorized": False,
    }
