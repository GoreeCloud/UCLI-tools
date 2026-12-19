# OpenCloud artifact retention decision policy

Internal document revision: rev.2.
Last edited: 2026-12-17T18:32:45+00:00.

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


## Transaction coordinator

The trusted internal adapter contract in artifact_transaction.py coordinates
both publication and reconciliation under a cooperating scope lock. It refuses
unresolved intent, rechecks the reviewed plan and staged artifact, requires
recoverable copies before mutation, and records durable intent before retirement.
It retires only planned eligible files before publishing to avoid a fourth
active file. Every retirement requires independent inventory readback; completion
requires exact final identities and bytes. Any ambiguous mutation stops without
automatic retry or restoration. The adapter must preserve durable pending intent
and reconcile uncertain begin/finish operations, including process death, before
admitting another transaction. The Boolean approval is not storage authority.
The adapter must separately verify scope, credentials, provenance, recoverability,
and exclude noncooperating writers or refuse operation. Synthetic in-memory tests
exercise sequencing and injected faults; they do not prove real storage durability,
atomicity, cross-process locking or Trash recovery. No live adapter is registered.

## Single-publisher journal (Linux development)

`PublisherJournal` supplies the local lock and durable intent boundary for a
trusted adapter. Provision one stable, private directory on a publisher host
with a local filesystem, reliable locking, and fsync. All publishers must run
through that same host and directory. Do not put it on an OpenCloud mount or
assume it excludes direct WebDAV clients or other hosts. The lock is scoped to
one product/platform. The journal keeps pending intent plus the last verified
completion; start and completion are not admitted with malformed or conflicting
state. Recovery receipts must be opaque identifiers, never credentials.

The SQLite journal retains the exact plan and recovery receipts after an
uncertain or interrupted operation. Reconciliation may inspect those records;
it must not retry, restore, or clear a pending plan just because the lock is
now available. Completion stores a final readback digest and clears pending in
one transaction. The tests exercise separate processes, real abrupt exit, and
fault injection against synthetic data. They do not prove host power-loss
behavior, cross-host exclusion, live OpenCloud write guards, or restoration.

## OpenCloud 9.1.1 disposable provider qualification (2026-12-19)

`tools/artifact_qualification/opencloud-9.1.1-probe.sh` accepts only the
SHA-256-pinned official Linux/amd64 executable. It starts a temporary server
with a new synthetic account and only loopback inside a fresh Linux network
namespace. It neither reads production credentials nor accepts a server URL.
Its output reports capability observations; exit zero does not grant admission.

Synthetic results on OpenCloud 9.1.1 (the deployed installation also reports
9.1.1; its settings and concurrency were not tested):

| Operation | Observed result |
|---|---|
| Occupied PUT with `If-None-Match: *` | 204, replaced the fixture bytes |
| Stale WebDAV DELETE with `If-Match` | 204, the fixture was retired |
| Stale ordinary MOVE with `If-Match` | 201, the source moved |
| Occupied ordinary MOVE with `Overwrite: F` | 412, both original fixtures intact |
| Occupied Trash restore with `Overwrite: F` | 412, occupant intact |
| Original-path restore after clearing the synthetic collision | Exact original bytes recovered |
| File LOCK / DELETE with no token | 200 / 423, file remained |
| File LOCK with DAV If, stale and current ETags | Both requests 423; no qualifying guarded retirement |
| Folder LOCK at depth infinity / create without token | 200 / 201, a new file appeared inside the lock |
| Graph exact-item DELETE with a stale precondition | 405; item remained, path not a qualified alternative |

**Do not admit this WebDAV path as a live transaction adapter.** The normal
conditional create and retirement headers are insufficient on the tested
configuration. A local journal records intent and the cooperative lock excludes
other publishers using that journal, but neither excludes edits by unrelated
clients. A viable path must enforce exclusive writer admission or provide a
separately qualified server-side mutation guard. Destination no-overwrite and
exact-byte recovery are necessary, not sufficient. No live ACL, server setting,
APK, publication, or rollback file was changed.
