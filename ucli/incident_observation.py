"""Opt-in observation of a small fixed set of local, read-only UCLI checks."""
import datetime as dt
import json
import os
import secrets
import sys
from contextlib import ExitStack
from pathlib import Path

from . import __version__, files, text, incident, incident_retention

# Do not derive executable behavior from registry entries or caller strings.
OPERATIONS = {
    "ucli.file.hash": (files.digest, "file hash"),
    "ucli.text.count": (text.count, "text count"),
    "ucli.text.json-check": (text.json_check, "text json-check"),
}
MAX_RECEIPTS = 256


def _result(ok, status, **extra):
    return {"schema_version": 1, "ok": ok, "status": status, **extra}


def _quota(fd):
    # Bound all entries, including stale stages; no automatic deletion.
    with os.scandir(fd) as entries:
        for number, _ in enumerate(entries, 1):
            if number >= MAX_RECEIPTS:
                return False
    return True


def observe(directory, operation, operand, apply=False):
    """Run one explicitly selected check and record a sanitized failure."""
    if sys.platform != "linux":
        return _result(False, "unsupported-platform")
    if operation not in OPERATIONS:
        return _result(False, "unsupported-operation")
    check_exit = None
    outcome = None
    reference = None
    publication_started = False
    try:
        with ExitStack() as stack:
            fd, _ = incident_retention._directory(Path(directory) / "unused", stack)
            if not _quota(fd):
                return _result(False, "directory-budget")
            if not apply:
                return _result(True, "preview")
            fn, label = OPERATIONS[operation]
            try:
                fn(operand)
            except (OSError, ValueError, RecursionError, OverflowError):
                # No argv values, raw errors, hashes, contents, host identity,
                # environment, subprocess output or caller-provided labels.
                check_exit = 1
            else:
                check_exit = 0
                return _result(True, "check-passed", check_exit=0)
            reference = "UCLI-OBS-" + secrets.token_hex(16).upper()
            model = {
                "schema_version": 1, "reference": reference,
                "tool": "UCLI", "version": __version__, "host": "unknown",
                "context": "Explicit owner-local observed check; input omitted",
                "events": [{
                    "kind": "observed", "at": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "command": "ucli " + label + " [operand omitted]",
                    "expected": "Check completes successfully",
                    "actual": "Read-only check failed; details intentionally omitted",
                    "exit_code": 1, "impact": "Selected check failed; wider impact unknown",
                    "risk": "read-only",
                }],
            }
            # This is the normalized wrapper check status, not an external
            # subprocess exit code. The observation is an open incident.
            incident.check(model)
            data = (json.dumps(model, ensure_ascii=True, indent=2) + "\n").encode("ascii")
            publication_started = True
            result = incident_retention._publish(fd, reference + ".json", data)
            if result["ok"]:
                outcome = _result(False, "failure-recorded", check_exit=1, reference=reference)
            elif result["status"] == "publication-uncertain":
                outcome = _result(False, "failure-recording-uncertain", check_exit=1, reference=reference)
            elif result["status"] == "staging-uncertain":
                outcome = _result(False, "failure-staging-uncertain", check_exit=1)
            else:
                outcome = _result(False, "failure-not-recorded", check_exit=1)
            return outcome
    except (OSError, ValueError, RecursionError, OverflowError):
        # Distinguish refusal before execution from a check that already ran.
        if check_exit == 0:
            return _result(False, "check-passed-cleanup-uncertain", check_exit=0)
        if check_exit == 1:
            if outcome is not None and outcome["status"] != "failure-recorded":
                return outcome
            if publication_started:
                return _result(False, "failure-recording-uncertain", check_exit=1, reference=reference)
            return _result(False, "failure-not-recorded", check_exit=1)
        return _result(False, "refused")
