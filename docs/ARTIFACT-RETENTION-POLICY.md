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

## Exclusive-publisher project rehearsal (same disposable version)

Run the pinned harness with the optional `exclusive-publisher` argument to
exercise a separate project space. A synthetic bootstrap administrator
creates the space, grants its dedicated publisher Manager and one reader
Space Viewer, and then is removed from the space membership. The publisher
checks the complete root permission list for exactly those two user IDs and
roles; no group or link grant is present. A separate ordinary nonmember and
the removed bootstrap account cannot read or write the trial files. The
viewer downloads the exact bytes but cannot overwrite, create, delete, or
move a file, including while the active inventory temporarily has a vacancy.

This configuration recovered a retired synthetic file byte-for-byte, then
rotated a later build with the candidate kept locally before publication.
Complete active-folder reads via the separate viewer saw 3 → 2 → 3 and
confirmed the exact bytes of retained builds 4 and 5 plus incoming build 6.
The test is controlled evidence for a project with one writer, not proof that
HTTP conditionals are atomic, that system administrators cannot regain access,
or that the existing personal delivery directory has this configuration.
Do not reuse shared publisher credentials or admit other managers, editors,
groups, writable public links, or direct storage writers.

Before live use, provision a distinct project, dedicate an approved publisher
identity and single execution host, audit complete read-only membership and
unrelated direct-write channels, then run the synthetic checks with the live
configuration. Connect the durable journal to the provider adapter and
qualify reconciliation before moving or publishing any real APK. Keep existing
links, files, and rollback copies unchanged until a separate approved cutover.

## Project-scoped dummy-file CLI (not a publisher)

`tools/artifact_qualification/project_fixture_cli.py` is a proposed qualification
client, not installed on the servers. It takes an explicit reviewed project ID,
a publisher subject ID, and a separately approved credential via inherited
file descriptor. Never repurpose the credentials or widen the path allowlist
of an installed personal-space helper. Live HTTPS origin is pinned, redirects
and proxies disabled; the lab mode is limited to the disposable network
namespace. No credential values, response bodies or real artifact paths are
logged. This source is not approval to install or run it on the live instance.

Preflight is read-only. Use `--viewer-id` only for the approved viewer; any other grant is refused. It verifies the caller's identity, exact unique project
name and ID, 10 MiB quota, a single expected manager plus at most one explicitly reviewed read-only viewer, and a complete
independent empty-root read. An explicit apply creates one fresh synthetic
subfolder and writes one fixed JSON file there, then reads it back byte-for-byte.
It will not overwrite, delete, change access, accept a file from the operator,
or repeat against a nonempty project. Failure after starting requires operator
readback, never automatic retry. Repeated apply, wrong project and wrong subject
refused in the disposable OpenCloud 9.1.1 integration test. This does not validate
the live credential, a live write path, production rotation, or APK delivery.

### Qualification-space role handoff

The disposable `roles` harness tests `project_role_cli.py` without touching the
live service. The optional standalone installation binds the command to one
owner-private, exact qualification project identity. It
creates no user or credential itself. Both the current manager and pre-provisioned
test publisher must authenticate as the exact reviewed subjects using distinct
approved credential descriptors. It requires the exact empty private project
and one original Manager before changing a role. The synthetic handoff grants
the new publisher Manager through the documented Graph project membership
route with one internal object ID, then confirms its independent access before
changing the previous manager to Space Viewer. A repeat or uncertain step
stops; the temporary two-manager phase neither qualifies nor performs any file
write. The harness subsequently tests the new manager's exact dummy-file upload
and the original account's read-only access. No email address or external guest
is admitted.

On the installed VPS CLI, the approved REST prefix currently does not include
the Graph beta or legacy sharing endpoints required for project role mutation.
Do not expand that prefix or export credentials from the installed CLI. The
standalone command is not a credential source. Its install status is offline;
a handoff requires two independent, securely enrolled credential descriptors
for the bound owner and the dedicated test publisher, an exact project/owner
match, and explicit live confirmation. The publisher must have the review
account name and no pre-existing project grants. The command cannot create
accounts, change other spaces, or publish APKs. If credentials are unavailable,
installation can be verified but live role handoff cannot be exercised.

### Secure terminal enrollment for the approved manager

On Debian with user-scoped systemd credential encryption, the separate
`gc-opencloud-qualification-enroll-manager enroll` launcher requires a real
TTY and a hidden prompt. It checks the exact existing Manager identity, empty
project, and complete sole-manager grants before encrypting the supplied
app password or bearer credential for the current VPS user and host. This is
a separately provided credential, not the stored personal CLI credential.
No password appears in command arguments, stdout, logs or chat. No credential
is overwritten, and no roles or files in OpenCloud change. This storage is
available to the owning OS account; it is not isolation from that account.
`status` is offline and `verify` does read-only provider qualification. A test
publisher is a separate identity and must not be provisioned until this
manager preflight passes.
