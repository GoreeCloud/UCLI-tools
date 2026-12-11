"""Universal Doctor: bounded local resource observations, never repairs."""
import os
import sys
from . import system


def _capacity(total, available):
    if (type(total) is not int or type(available) is not int
            or total <= 0 or not 0 <= available <= total):
        return {"state": "unavailable", "reason": "invalid-observation"}
    state = "attention" if available * 10 < total else "observed"
    return {"state": state, "total_bytes": total, "available_bytes": available,
            "available_basis_points": available * 10000 // total,
            "reason": "below-advisory-10-percent" if state == "attention" else "within-advisory-range"}


def resources(path):
    """Inspect CPU count, one selected filesystem, and Linux memory only."""
    try:
        count = os.cpu_count()
        cpu = ({"state": "observed", "logical_cpus": count}
               if type(count) is int and count > 0 else {"state": "unavailable"})
    except OSError:
        cpu = {"state": "unavailable"}
    try:
        disk = system.disk(path)
        storage = _capacity(disk["total_bytes"], disk["free_bytes"])
    except (OSError, ValueError, KeyError, TypeError):
        storage = {"state": "unavailable", "reason": "observation-failed"}
    if sys.platform != "linux":
        memory = {"state": "unsupported", "reason": "linux-only"}
    else:
        try:
            mem = system.memory()
            memory = _capacity(mem["MemTotal_bytes"], mem["MemAvailable_bytes"])
        except (OSError, ValueError, KeyError, TypeError):
            memory = {"state": "unavailable", "reason": "observation-failed"}
    checks = {"cpu": cpu, "filesystem": storage, "memory": memory}
    states = {x["state"] for x in checks.values()}
    outcome = ("attention" if "attention" in states else
               "partial" if states & {"unavailable", "unsupported"} else "observed")
    return {"schema_version": 1, "kind": "local-resource-observation",
            "status": outcome, "ok": outcome == "observed", "checks": checks,
            "complete": not bool(states & {"unavailable", "unsupported"}),
            "health_certified": False, "repair_attempted": False,
            "authorization_granted": False}
