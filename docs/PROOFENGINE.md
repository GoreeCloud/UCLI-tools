# ProofEngine — local file digest verification

`python3 -B -m ucli file verify-hash PATH EXPECTED_SHA256` compares a
regular file with an independently obtained SHA-256 digest. Use a trusted,
owner-controlled static tree, never an adversarial or concurrently modified
tree. Input is bounded to 256 MiB, reads in 64 KiB chunks, and checks open
descriptor identity and metadata before/after reading and pathname metadata
at the end. No writes, subprocess, network, or automatic execution.

The schema-1 JSON receipt reports match, mismatch, changed,
missing-or-changed, unreadable-or-unsafe, or size-limit. Exit 0 only for
match, 1 otherwise; malformed expected digest is a CLI validation error.
No path or file content in the receipt; digests can themselves be sensitive.
Keep output private when appropriate. This is not an atomic snapshot, signed
receipt, proof of origin, privilege grant, or hostile-path guarantee.
Metadata checks cannot establish absence of all concurrent modifications.
No claim of cryptographic authenticity without a separately trusted digest.

Standard-library hashlib and hmac; reuse existing regular-file reader.
The existing file hash command is unchanged. Scope is owner-local only.
Mesh connection required-unqualified; future contract must deny arbitrary
paths/digests and separately qualify exact bounded synthetic projection.
No release or installation implied.

Windows pathname and descriptor timestamps may differ; verification compares identity and size across APIs, and checks metadata stability within each API. Reparse points are refused. This does not provide hostile-path or atomic guarantees.

Existing file hash and compare commands refuse detected regular-file identity, size or metadata changes and reparse points. They share ProofEngine metadata helpers. This does not establish an atomic tree snapshot or trusted provenance.
