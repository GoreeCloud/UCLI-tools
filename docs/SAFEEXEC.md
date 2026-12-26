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

## Separate reviewed private-workspace apply candidate

    python3 -B -m ucli file copy-reviewed SOURCE DESTINATION EXPECTED_PLAN_SHA256
    python3 -B -m ucli file copy-reviewed SOURCE DESTINATION EXPECTED_PLAN_SHA256 --apply

Linux only. Use distinct simple names in the same trusted, quiescent,
current-user-owned mode-0700 local workspace. Existing copy-plan and
copy-recheck remain advisory. Digest is a reviewed-plan binding, not
Identity authorization; explicit local --apply and OS permissions are
required. No remote grant or production approval. Descriptor-relative
no-follow traversal, exclusive mode-0600 staging, bounded copy (256 MiB),
source metadata/digest checks, independent staged readback and no-replace
hard-link publication; fsync file and directory. Filesystem must support
these primitives. No automatic overwrite, destination deletion, rollback,
source deletion or permission replication. On failure inspect receipt:
published-unconfirmed means destination may exist; never blindly retry.
A staging cleanup failure requires manual inspection of private workspace.
Do not use shared, hostile, concurrently modified, network or production
trees. No crash-recovery guarantee; local owner-only fixture scope.
No general execution engine, live Mesh or installed release.

The reviewed-copy candidate now requires post-publication descriptor/path identity, private mode, single-link count and bounded SHA-256 readback before success. If the published name or content is changed, the operation reports published-unconfirmed, leaves the observed destination untouched and requires manual review. This is an additional observation, not an adversarial concurrency or crash-recovery guarantee.

## Read-only interruption observation

    python3 -B -m ucli file copy-observe SOURCE DESTINATION EXPECTED_PLAN_SHA256

Linux private quiescent workspace only. Reconstruct the exact retained advisory plan binding from stable source bytes, metadata and parent identity without asserting current destination absence. Inspect the named destination and bounded staging-name inventory (4096 entries); no staging payload reads, path disclosure, deletion, repair, retries or writes. Exit 0 only for matching private single-link destination bytes with no staging entries; other observations exit 1, including matching destination with outstanding stage, absent destination, conflict, changed plan or indeterminate evidence. A matching destination is content observation, not proof of successful execution, fsync, authorization or recovery. A stage alias is identified by inode and device, not a trusted journal. Unrelated or ambiguous staging entries remain untouched. The actual process-interruption tests exit after stage fsync, link and stage unlink; they are not power-loss tests. No automatic cleanup or repair, hostile same-UID protection or production/Mesh qualification.

## Cooperative workspace admission

Reviewed preview and observation take a nonblocking shared advisory flock on the opened directory inode; reviewed apply takes an exclusive flock for the whole operation. No lock file is created. Busy workspaces refuse without waiting. Before any apply or reviewed preview, unresolved stage entries block admission; malformed or over-budget inventory fails closed. Recheck inventory immediately before exclusive publication and after final readback. A killed process releases its advisory lock but its staging evidence is preserved and blocks a new reviewed copy. No cleanup or retry is authorized by a refusal. Earlier copy-plan/recheck remain advisory and do not reserve the workspace. Only cooperating updated commands on supported trusted local Linux filesystems are coordinated; older clients and arbitrary same-UID actors need not respect flock. This is not durable transaction journaling, a remote lease or an atomic snapshot.

## GoreeCloud signature capability — SafeExec Continuity Witness

A successful reviewed copy now emits an opaque continuity_witness_sha256
over its exact reviewed plan digest and source/destination descriptor
identity/metadata, plus the workspace identity. Retain the successful
receipt independently in a trusted owner-private record. A matching
observation also exposes its current digest, but **never** replace a
retained pin with an untrusted current observation to make a check pass.

    python3 -B -m ucli file copy-witness SOURCE DESTINATION EXPECTED_PLAN_SHA256 EXPECTED_WITNESS_SHA256

The check reuses the shared workspace lock and bounded copy observation.
It requires matching content, exact retained plan, no outstanding stages,
private single-link destination and matching independently retained
witness. Identical-content replacement or relevant metadata drift refuses
the retained witness even if normal content observation passes. No raw
inode or path metadata added to witness output. Atime is excluded;
reads may update atime. This is local point-in-time identity evidence,
not a signature, authenticity proof, trusted timestamp, proof of
unchanged history, durable transaction journal, power-loss qualification
or authorization. Filesystem/inode reuse, metadata changes, restoration
or migration can invalidate or limit continuity. No automatic cleanup,
retry, repair, key enrollment, remote grant or production admission.
Use only the existing trusted quiescent local Linux workspace. Retention
and authenticated custody of the pin remain external responsibilities;
Passwordless, Open Sync, Identity, Mesh, Wardveil and GoreeShield
integration are required-unqualified.

Continuity witness issuance also requires a bounded post-publication source content readback against the reviewed digest. A failed check preserves the published destination and refuses the witness. This is not an atomic snapshot or adversarial concurrency guarantee.
