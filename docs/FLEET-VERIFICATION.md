# UCLI fleet bundle admission (development preview)

Issue #18: first read-only admission gate for a **clean**, trusted, quiescent Linux AMD64
payload directory. The verifier is not an installer and does not execute any
payload code, inspect credentials, access the network, sign artifacts or grant access.

Create a separate approved manifest in private storage only after independently
reviewing exact source, build evidence, licensing, platform and dependencies.
Schema 1 wraps the existing regular-file SHA-256 manifest:

    {"schema_version":1,"kind":"ucli-fleet-bundle","platform":"linux-amd64",
     "source_commit":"<40 lowercase hex>","payload":<file manifest JSON>}

Generate the payload inventory with the existing file manifest command in a
private location outside the payload. Include SOURCE-COMMIT (exact lowercase
commit followed by LF), LICENSE, core package, Documentor package and the native
ADM binary. Inventory the entire payload, including all additional files.
The approval authority must separately provide the expected SHA-256 of the exact
approval JSON bytes; do not regenerate it from a drifted target or treat a
self-generated checksum as approval.

From independently trusted verifier source, never from the candidate bundle:

    python3 -B -m ucli fleet verify PAYLOAD APPROVAL_JSON APPROVED_SHA256

Exit 0 means exact manifest match, exit 1 means refusal or drift. JSON reports
aggregate counts only; no paths, content, digests or credentials are projected.
Missing, extra, changed, duplicate or invalid records are refused or flagged.
Existing manifest bounds: 10,000 entries, 256 MiB aggregate, 4 MiB JSON. Reject
links and special entries. Supported scope Linux AMD64 only. Does not verify
mode/ownership, executable architecture, signatures, dependency closure,
launchers, installed state, concurrent/hostile tree safety or actual module behavior.
Do not promote a successful check to deployment authorization. Stage and smoke
test separately; preserve known-good launcher and rollback. No automatic
updates or future-device authorization. Mesh integration required-unqualified;
no remotely callable command or production access.
