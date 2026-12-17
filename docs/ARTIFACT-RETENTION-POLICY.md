# OpenCloud artifact retention decision policy

Internal document revision: rev.1.
Last edited: 2026-12-17T18:25:54+00:00.

This additive pure Python module implements the three-actual-file maximum
from GoreeCloud Directive section 8.1. It is not a publisher or a storage
connector. It does not enumerate, upload, delete, restore, or schedule.

A trusted adapter must enumerate the entire product/platform directory
recursively, independently verify every file's ownership, numeric build,
content digest, size, storage identity, ETag, applicable signature and
provenance, and identify rollback dependencies. Refuse unknown files,
nested paths, ambiguous chronology, duplicate IDs/digests/builds, and
incomplete inventories. The initial contract supports one self-contained
artifact per numeric build. Sidecars or other product-specific ordering
require a separately qualified contract.

The shared plan retains the latest three and refuses retirement of a
required rollback file. An optional staged incoming artifact must be
distinct and strictly newer; it has no active storage identity. Recheck
the complete inventory under a cooperating per-product lock, then use a
qualified guarded, recoverable storage operation. Verify final retained
identities and incoming bytes against independent readback. A plan is
not authorization. It neither proves actual signatures nor guarantees
atomicity, concurrency exclusion or recoverable Trash.

Test with python -B -m unittest discover -s tests -p test_artifact_retention.py -v.
Before live use, qualify the authenticated OpenCloud adapter, shared
serialization, recovery receipts, interrupted/uncertain operations,
scheduled drift reconciliation and all applicable MIPS. No live write,
deployment, scheduled job or Stable/Anchor qualification is implied.
