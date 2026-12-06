"""Verify a private, explicitly anchored ordered incident snapshot inventory."""
import hashlib
import hmac
import json
import re
import sys
from contextlib import ExitStack

from . import incident, incident_retention as retention
from .wiki import pairs

SHA = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.json")


def verify(manifest, expected_sha256):
    """Check exact bytes against an independently trusted manifest digest.

    Never discover, write, execute, or transmit files. Only listed basenames
    in the manifest's private directory are read.
    """
    if sys.platform != "linux":
        return retention._result(False, "unsupported-platform")
    if not isinstance(expected_sha256, str) or not SHA.fullmatch(expected_sha256):
        return retention._result(False, "refused")
    try:
        with ExitStack() as stack:
            fd, name = retention._directory(manifest, stack)
            data = retention._read(fd, name)
            if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected_sha256):
                return retention._result(False, "anchor-mismatch")
            spec = json.loads(data.decode("utf-8"), object_pairs_hook=pairs)
            if (not isinstance(spec, dict) or set(spec) != {"schema_version", "snapshots"}
                    or type(spec["schema_version"]) is not int or spec["schema_version"] != 1
                    or not isinstance(spec["snapshots"], list)
                    or not 1 <= len(spec["snapshots"]) <= incident.MAX_EVENTS):
                return retention._result(False, "refused")
            seen = {name.casefold()}
            for row in spec["snapshots"]:
                if (not isinstance(row, dict) or set(row) != {"name", "sha256"}
                        or not isinstance(row["name"], str) or not NAME.fullmatch(row["name"])
                        or ".." in row["name"] or row["name"].casefold() in seen
                        or not isinstance(row["sha256"], str) or not SHA.fullmatch(row["sha256"])):
                    return retention._result(False, "refused")
                seen.add(row["name"].casefold())
            prior = None
            for index, row in enumerate(spec["snapshots"], 1):
                raw = retention._read(fd, row["name"])
                if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), row["sha256"]):
                    return retention._result(False, "snapshot-mismatch")
                model = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs)
                incident.check(model)
                if len(model["events"]) != index or (
                    prior is not None and {**model, "events": model["events"][:-1]} != prior
                ):
                    return retention._result(False, "lineage-mismatch")
                prior = model
            return retention._result(True, "verified")
    except (OSError, ValueError, RecursionError, OverflowError):
        return retention._result(False, "refused")
