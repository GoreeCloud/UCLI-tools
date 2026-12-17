"""Read-only classification of a pending artifact transaction.

Snapshots and the pending intent must be independently verified by the adapter
under its scope lock. Classification is evidence, never authority to mutate or
clear a journal; unknown outcomes require operator review.
"""
from enum import Enum
from .artifact_retention import _inventory, recheck, verify_final


class PendingState(str, Enum):
    ORIGINAL_INVENTORY = "original-inventory"
    RETIREMENT_PREFIX = "retirement-prefix"
    EXACT_FINAL_INVENTORY = "exact-final-inventory"
    DIVERGED = "diverged"


def classify_pending(expected, original, observed, *, complete):
    """Compare a trusted intent's original inventory against fresh readback.

    Reject malformed intent or incomplete readback. Never infer that a request
    did not run from unchanged storage, or retry an incomplete transaction.
    """
    plan = recheck(expected, original, complete=True)
    before = _inventory(plan.platform, plan.product, original, True)
    actual = _inventory(plan.platform, plan.product, observed, complete)
    if actual == before:
        return PendingState.ORIGINAL_INVENTORY
    try:
        verify_final(plan, actual, complete=True)
    except ValueError:
        pass
    else:
        return PendingState.EXACT_FINAL_INVENTORY
    remaining = before
    for retired in plan.retired:
        remaining = tuple(artifact for artifact in remaining if artifact != retired)
        if actual == remaining:
            return PendingState.RETIREMENT_PREFIX
    return PendingState.DIVERGED
