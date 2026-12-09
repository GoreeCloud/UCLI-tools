# Reference evidence review — offline development candidate

Part of [issue #44](https://github.com/GoreeCloud/UCLI-tools/issues/44).
The existing gap review checks record structure. This separate command compares
owner-reviewed reference identity observations with an explicit scope. It does
not query a provider, verify signatures or authenticate a collector. It never
creates, updates, or closes work. A matching receipt is not proof of existence,
freshness of the actual provider, implementation, or completion.

    python3 -B -m ucli capability review-references GAP GAP_SHA SCOPE SCOPE_SHA RECEIPTS RECEIPT_SHA

Three owner-local, trusted quiescent regular JSON files, each independently
reviewed and SHA-256 bound, max 256 KiB each, strict schema version 1, no duplicate
keys. Do not pass secrets or private family data. Paths and digests can be visible
in argv/history. Keep files, receipt output and their private parent directories
owner-only. Reuse the regular-file checks in gap review; no hostile-directory
sandbox or authenticated digest authority.

1. GAP uses the [gap schema](CAPABILITY-GAP-REVIEW.md). All structural and
   completeness checks must pass. It must contain 1–64 distinct work references.
   Shared exact references are deduplicated; case aliases fail closed.
2. SCOPE is an independently reviewed exact allowlist. It has exactly
   schema_version, gap_sha256, entries. Each entry has reference and identity.
   Scope must cover exactly every reference in the gap snapshot; no extras or
   aliases. The reference is reconstructed from its expected identity.
3. RECEIPTS has exactly schema_version, gap_sha256, scope_sha256, observations.
   Each observation has reference, outcome, identity, observed_at. Reference
   must be in scope and unique. The identity for a found outcome is the observed
   provider identity (same closed schema below); for other outcomes it is null.
   A caller must use separately qualified, authorized read-only collectors and
   independently verify their evidence before approving the receipt digest.
   The receipt is not a signed or authenticated provider response.

Identity schemas (all numeric IDs are positive integers below 10^12; UUIDs
are lowercase canonical hex/hyphen strings; GitHub repositories must match
GoreeCloud/name with 1–100 safe ASCII name characters, excluding . and ..):

| Reference example | Exact identity object fields |
| --- | --- |
| github:GoreeCloud/example#1 | kind: github-pr or github-issue; repository: GoreeCloud/example; number: 1 |
| commit:GoreeCloud/example@<40 lowercase hex> | kind: github-commit; repository; sha |
| vikunja:3 | kind: vikunja-task; task_id: 3; project_id: independently approved numeric ID |
| plane:EXAMPLE-5 | kind: plane-item; project_identifier: EXAMPLE; sequence_id: 5; project_id and item_id: independently approved UUIDs |

All fields are mandatory and extra fields rejected. Plane identifier resolution
and GitHub issue/PR distinction must be established by the authorized collector,
not guessed. In particular, a failed or unauthorized request, masked 404, partial
page, timeout or ambiguous match must not be converted into a definite absence.

Outcomes: found, denied, unavailable, not-found, ambiguous. Nonfound outcomes
are reported claims only. Missing observations remain missing, never inferred
as absence. UTC timestamps must be YYYY-MM-DDTHH:MM:SSZ; claimed observations
older than 24 hours or in the future are flagged using the local wall clock.
This is a timestamp comparison, not proof that the collector observed it then.
The expected identity must exactly match the observation, including project,
repository, item kind and IDs. A wrong or absent identity cannot count as success.

Exit 0: all exact scoped identities correspond to supplied fresh observations.
Exit 1: missing, mismatched, stale, future or nonfound observation, or rejected
input. Output contains fixed finding codes, counts and one-based positions
in lexical reference order (keep these local); no raw reference strings,
private paths, source text, provider response or digest. Authentication,
completion verification, remote execution and production flags always false.
Empty scopes cannot pass. Evidence can be forged or replayed with a changed
claimed timestamp if an untrusted actor can supply the reviewed digests; this
tool does not replace independently controlled approval and trusted collection.

No network, subprocess, dependencies, writes or hidden credential access.
Existing GitHub and work-management read clients remain the designated
collectors pending separately scoped end-to-end qualification. Mesh registration
is required-unqualified; a future status-only synthetic fixture must not accept
caller paths, private records, raw reference values or live credentials.
