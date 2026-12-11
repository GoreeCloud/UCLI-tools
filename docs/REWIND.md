# Rewind — offline recovery candidate review

Development candidate: `python3 -B -m ucli recovery review ROOT MANIFEST_PATH EXPECTED_SHA256`.

Use a trusted, quiescent owner-controlled staged tree and an independently
reviewed manifest stored outside it. Obtain the exact SHA-256 independently;
a digest is not a signature or authorization. The command reads the bounded
manifest once, validates identity, metadata stability, raw-byte digest and
existing strict manifest schema before scanning the selected root. It reuses
the existing regular-file manifest scanner: at most 10,000 entries, 256 MiB
aggregate hashing, 4 MiB manifest. No path derived from manifest is opened.
The same-stat-API metadata comparison avoids cross-API timestamp differences.
Symlinks and reparse points are refused within scanner scope. This is not
hostile-path or concurrent-tree protection.

JSON reports aggregate file/byte/difference counts without filenames or raw
manifest content. Exit 0 means a nonempty regular-file content match only.
Mismatch or empty manifest returns exit 1 with structured counts. Invalid
digest, schema, unreadable/unsafe input or exceeded limits exits 1 with
a generic diagnostic. No metadata, permissions, ownership, empty directory,
snapshot atomicity, provenance, service consistency, actual restore, backup
provider, or disaster-recovery readiness certified. No restoration,
deletion, overwrites, network requests, or execution grant. Keep results
private when appropriate. Actual provider-backed restore and independent
recovery verification require separate approval and tests. Mesh remains
required-unqualified; no remote inputs or live deployment.

Manifest validation refuses a file path that is also a directory ancestor of another listed file, before scanning the candidate tree. Lexically similar siblings remain valid.
