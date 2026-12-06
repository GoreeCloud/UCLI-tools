# Anchored incident lineage verification (development)

Linux-only owner-local read-only verification of an explicitly selected
sequence of private incident snapshots. An independently preserved trusted
SHA-256 of the exact manifest bytes is required. The manifest is a single
owner-only 0600 regular JSON file in the existing owner-only 0700
directory containing the selected snapshots. Trusted quiescent parents
and local filesystem required; no automatic inventory or anchor creation.

    python3 -B -m ucli incident verify-lineage PRIVATE_MANIFEST.json EXPECTED_SHA256

Manifest schema version 1: exactly schema_version and snapshots, with
snapshots a list of 1–64 objects containing exactly name (simple JSON
basename in the same directory) and sha256 (lowercase 64 hex digits).
List snapshots from the original single observed event onwards, one
additional event per record, without gaps or duplicate names. Prepare
the manifest from verified evidence in a private workspace; preserve its
digest independently under an approved evidence-retention procedure.
Do not recompute the expected digest from an untrusted current manifest
and call that authentication. The digest is not a secret or signature.

Checks exact manifest bytes, per-snapshot SHA-256, private regular file
permissions/link count, original incident schema and exact semantic
predecessor metadata/event prefix. At most 64 snapshots of 64 KiB each,
plus one 64 KiB manifest. Reject absolute/nested/traversal paths, duplicate
keys/names, case-fold collisions, manifest self-reference and invalid
schema. Read only listed basenames, never unrelated entries.

Exit 0 verified; exit 1 refused, anchor-mismatch, snapshot-mismatch,
lineage-mismatch, unsupported-platform. JSON contains only schema_version,
ok, status. No hashes, paths, record text, counts, writes, network, or
command execution. On refusal or mismatch preserve evidence and inspect
against the independent anchor; no automatic repair, deletion or baseline
replacement.

Detects alteration or inconsistent history within the supplied anchored
sequence. Does not discover unlisted forks or omitted newer snapshots,
prove author identity, verify truth of evidence, provide signatures,
immutable storage, or protect against compromise of the independent
anchor. No automatic anchor enrollment. Registry
ucli.incident.verify-lineage: local-read/linux-only/required-unqualified.
Separate scoped Mesh status-only contract qualification required.
