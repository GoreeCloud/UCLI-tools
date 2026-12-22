"""Extend a private incident by one event without modifying earlier versions."""
import json
import os
import sys
from contextlib import ExitStack

from . import incident, incident_retention as retention
from .wiki import pairs


def extend(source, event, destination, apply=False):
    """Validate a predecessor and one supplied event; publish a new snapshot."""
    if sys.platform != "linux":
        return retention._result(False, "unsupported-platform")
    outcome = None
    try:
        with ExitStack() as stack:
            sfd, sname = retention._directory(source, stack)
            efd, ename = retention._directory(event, stack)
            dfd, dname = retention._directory(destination, stack)
            prior = json.loads(retention._read(sfd, sname).decode("utf-8"), object_pairs_hook=pairs)
            incident.check(prior)
            addition = json.loads(retention._read(efd, ename).decode("utf-8"), object_pairs_hook=pairs)
            if not isinstance(addition, dict) or addition.get("kind") not in (
                    "diagnosis", "remediation", "validation", "resolution"):
                return retention._result(False, "refused")
            # Preserve the complete prior event sequence and metadata.
            updated = {**prior, "events": [*prior["events"], addition]}
            incident.check(updated)
            data = (json.dumps(updated, ensure_ascii=True, indent=2, allow_nan=False) + "\n").encode("ascii")
            if len(data) > incident.MAX_BYTES:
                return retention._result(False, "refused")
            try:
                os.stat(dname, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return retention._result(False, "destination-exists")
            if not apply:
                return retention._result(True, "preview")
            outcome = retention._publish(dfd, dname, data)
            return outcome
    except (OSError, ValueError, RecursionError, OverflowError):
        return retention._after_close_failure(outcome)
