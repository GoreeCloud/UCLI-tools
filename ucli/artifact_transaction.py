"""Storage-neutral, fail-closed retention transaction coordinator.

Trusted internal adapter only. No live storage implementation or authority.
The adapter must qualify scoped locking, durable intent, recovery, independent
readback, and guarded mutations; Python calls cannot establish those properties.
"""
from dataclasses import dataclass
from .artifact_retention import CAP, Plan, Artifact, recheck, verify_final, _inventory


@dataclass(frozen=True)
class Recovery:
    artifact: Artifact
    receipt: str


class UncertainTransaction(RuntimeError):
    """Pending intent must be reconciled before any further mutation."""


def _snapshot(adapter, expected):
    items, complete = adapter.inventory()
    return _inventory(expected.platform, expected.product, items, complete)


def _same(adapter, expected, wanted):
    if _snapshot(adapter, expected) != wanted:
        raise ValueError("inventory drift; stop")


def execute(adapter, expected, *, approved=False):
    """Execute a reviewed plan through an independently qualified adapter.

    Adapter is bound to the exact product/platform and authorization before
    entry. All methods execute under one cooperating lock. No automatic
    rollback or retry, including on timeout, interruption or ambiguous result.
    Durable pending intent must survive process death and failed completion.
    The adapter must reconcile uncertain begin/finish writes against its
    durable journal before admitting another transaction.
    Recovery receipts must identify actual recoverable bytes outside the
    active directory, not merely a promised backup or a Boolean assertion.
    """
    if approved is not True or type(expected) is not Plan:
        raise ValueError("explicit reviewed transaction required")
    with adapter.lock(expected.platform, expected.product):
        if adapter.pending() is not False:
            raise UncertainTransaction("prior intent unresolved")
        current = _snapshot(adapter, expected)
        recheck(expected, current, complete=True)
        if not expected.retired and expected.incoming is None:
            return verify_final(expected, current, complete=True)
        if expected.incoming is not None and adapter.verify_stage(expected.incoming) != expected.incoming:
            raise ValueError("staged artifact verification mismatch")
        recovery = []
        for artifact in expected.retired:
            receipt = adapter.prepare_recovery(artifact)
            if (type(receipt) is not Recovery or receipt.artifact != artifact
                    or not isinstance(receipt.receipt, str) or not receipt.receipt
                    or len(receipt.receipt) > 512 or not receipt.receipt.isprintable()
                    or any(r.receipt == receipt.receipt for r in recovery)):
                raise ValueError("invalid recovery receipt")
            recovery.append(receipt)
        _same(adapter, expected, current)
        if expected.incoming is not None and adapter.verify_stage(expected.incoming) != expected.incoming:
            raise ValueError("staged artifact changed")
        # begin must be durable before it returns. Even an ambiguous begin
        # must leave the adapter unable to admit a second transaction.
        try:
            adapter.begin(expected, tuple(recovery))
            if adapter.pending() is not True:
                raise ValueError("durable pending intent not observed")
            for receipt in recovery:
                _same(adapter, expected, current)
                if adapter.verify_recovery(receipt) is not True:
                    raise ValueError("recovery unavailable")
                adapter.retire(receipt)
                current = tuple(a for a in current if a != receipt.artifact)
                _same(adapter, expected, current)
            if expected.incoming is not None:
                if len(current) >= CAP:
                    raise ValueError("active inventory would exceed cap")
                _same(adapter, expected, current)
                if adapter.verify_stage(expected.incoming) != expected.incoming:
                    raise ValueError("staged artifact changed")
                adapter.publish(expected.incoming)
            final = _snapshot(adapter, expected)
            digest = verify_final(expected, final, complete=True)
            adapter.finish(digest)
            if adapter.pending() is not False:
                raise ValueError("transaction completion not observed")
            return digest
        except Exception:
            # Do not retry, restore, prune another file, or clear pending.
            raise UncertainTransaction("transaction outcome requires reconciliation") from None
