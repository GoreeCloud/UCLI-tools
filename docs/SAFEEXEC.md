# SafeExec — advisory copy planning

Development foundation. From reviewed source, use:

    python3 -B -m ucli file copy-plan SOURCE DESTINATION
    python3 -B -m ucli file copy-recheck SOURCE DESTINATION EXPECTED_PLAN_SHA256

The first operation reads a bounded regular file (existing 256 MiB hash
limit), checks source metadata, destination absence and parent identity,
rejects links/reparse points in the inspected path chain, and emits a
canonical SHA-256 binding over the advisory plan. The recheck recomputes the
same plan and exits 0 only for a matching digest; stale or unavailable
plans exit 1. Malformed arguments are rejected. Neither command writes or
executes anything; neither accepts --apply. The existing copy command is
unchanged and is not governed by this preview yet.

Plan output includes absolute local paths, digest, size and identity
metadata; keep it private. A hash is not a signature or approval. Observed
metadata cannot guarantee hostile or concurrent path safety or atomicity.
Use only a trusted, quiescent owner-controlled tree. Recheck is not a
reservation, proof of permissions or execution grant. No automated apply,
rollback, remote parameters, or production claims. Future apply requires
descriptor-bound operation, authorization, race/recovery tests and a
separate reviewed interface. Mesh connection remains required-unqualified.
