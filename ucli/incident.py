"""Bounded, local-only incident record structure and chronology checks.

Validation is not proof that a reported event occurred or that data is sanitized.
Never execute recorded commands or resolve paths from an incident record.
"""
import datetime as dt
import json
import re
import unicodedata
from pathlib import Path

from .wiki import bounded, pairs

MAX_BYTES = 64 * 1024
MAX_EVENTS = 64
MAX_TEXT = 2048
REFERENCE = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,95}")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
ROOT = {"schema_version", "reference", "tool", "version", "host", "context", "events"}
FIELDS = {
    "observed": {"command", "expected", "actual", "exit_code", "impact", "risk"},
    "diagnosis": {"detail", "confidence", "evidence"},
    "remediation": {"detail", "mode", "rollback"},
    "validation": {"original_operation", "regression", "evidence"},
    "resolution": {"status", "detail", "prevention", "follow_up"},
}
CHOICES = {
    "risk": {"read-only", "state-changing", "privileged", "destructive", "network-facing", "unknown"},
    "confidence": {"confirmed", "hypothesis"},
    "mode": {"fix", "workaround"},
    "original_operation": {"pass", "fail"},
    "regression": {"pass", "fail", "not-applicable"},
    "status": {"blocked", "workaround-validated", "fixed-and-verified"},
}


class Invalid(ValueError):
    """A stable non-sensitive error code."""


def require(condition, code):
    if not condition:
        raise Invalid(code)


def string(value):
    return (
        isinstance(value, str)
        and 1 <= len(value) <= MAX_TEXT
        and bool(value.strip())
        and all(c in "\n\t" or unicodedata.category(c) not in {"Cc", "Cf", "Cs"} for c in value)
    )


def timestamp(value):
    require(isinstance(value, str) and bool(TIMESTAMP.fullmatch(value)), "timestamp")
    # A timezone offset of -00:00 denotes unknown local offset in RFC 3339.
    require(not value.endswith("-00:00"), "timestamp")
    if value[-1] != "Z":
        require(int(value[-5:-3]) <= 23 and int(value[-2:]) <= 59, "timestamp")
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        raise Invalid("timestamp") from None


def check(model):
    require(isinstance(model, dict) and set(model) == ROOT, "root-schema")
    require(type(model["schema_version"]) is int and model["schema_version"] == 1, "schema-version")
    require(isinstance(model["reference"], str) and bool(REFERENCE.fullmatch(model["reference"])), "reference")
    require(all(string(model[k]) for k in ("tool", "version", "host", "context")), "metadata")
    events = model["events"]
    require(isinstance(events, list) and 1 <= len(events) <= MAX_EVENTS, "event-count")

    previous = None
    phase = "start"
    diagnosis = None
    mode = None
    passed = False
    recorded_status = "open"
    for event in events:
        require(isinstance(event, dict), "event-schema")
        kind = event.get("kind")
        require(isinstance(kind, str) and kind in FIELDS, "event-kind")
        require(set(event) == FIELDS[kind] | {"at", "kind"}, "event-schema")
        at = timestamp(event["at"])
        require(previous is None or previous <= at, "chronology")
        previous = at
        for key in FIELDS[kind]:
            value = event[key]
            if key == "exit_code":
                require(value is None or (type(value) is int and -(2**31) <= value < 2**32), "exit-code")
            elif key in CHOICES:
                require(isinstance(value, str) and value in CHOICES[key], "choice")
            else:
                require(string(value), "field")
        require(phase != "resolved", "event-after-resolution")
        if kind == "observed":
            require(phase == "start", "observation-order")
            phase = "observed"
        elif kind == "diagnosis":
            require(phase in {"observed", "diagnosed", "remediated", "validated"}, "diagnosis-order")
            phase = "diagnosed"
            diagnosis = event["confidence"]
            mode = None
            passed = False
            recorded_status = "investigating"
        elif kind == "remediation":
            require(phase == "diagnosed", "remediation-order")
            phase = "remediated"
            mode = event["mode"]
            passed = False
        elif kind == "validation":
            require(phase in {"remediated", "validated"}, "validation-order")
            phase = "validated"
            passed = event["original_operation"] == "pass" and event["regression"] != "fail"
        else:
            require(phase != "start", "resolution-order")
            status = event["status"]
            if status != "blocked":
                require(phase == "validated" and passed, "unvalidated-resolution")
                require(mode == ("fix" if status == "fixed-and-verified" else "workaround"), "resolution-mode")
                if status == "fixed-and-verified":
                    require(diagnosis == "confirmed", "unconfirmed-cause")
            phase = "resolved"
            recorded_status = status
    return recorded_status, len(events)


def validate(path):
    """Return only schema status and counts; never echo private values."""
    try:
        # The existing bounded regular-file reader rejects links/reparse points.
        # Parent directories must be trusted and quiescent.
        data = bounded(Path(path), MAX_BYTES)
        model = json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
        status, count = check(model)
        return {"schema_version": 1, "valid": True, "recorded_status": status, "events_checked": count}
    except Invalid as error:
        reason = str(error)
    except (OSError, ValueError, RecursionError, OverflowError):
        reason = "unreadable-or-invalid-json"
    return {"schema_version": 1, "valid": False, "reason": reason}
