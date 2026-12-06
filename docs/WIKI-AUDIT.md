# Bounded private wiki snapshot audit

`python3 -B -m ucli wiki audit ROOT MANIFEST` is a read-only local development
capability for an explicitly selected, owner-controlled, quiescent directory
and trusted JSON manifest. It does not create or modify records or fetch URLs.

Manifest schema: `{"schema_version":1,"files":{"wiki/index.md":"<64 lowercase hex SHA-256>"}}`.
Paths are root-relative Markdown files in named subdirectories. Each listed
parent must contain exactly its expected files; unrelated directories are not
enumerated. Use exact-byte revision hashes from a verified source, not a
manifest regenerated from potentially drifted documents.

The aggregate JSON receipt distinguishes missing, changed, invalid and
unexpected entries and simple inline local link targets. Only existence and
type are checked, not semantic correctness, anchor existence, external URL
health, Markdown reference-style links or a full CommonMark parse. External
and fragment-only links are skipped. Parent traversal outside root, symlinks
and reparse points are rejected; no file paths, content, hashes, or exception
text are returned. The command exits 0 only on a clean complete audit, else 1.
Limits: 512 files, 2 MiB per file/manifest, 32 MiB combined file data, 8192
links and 512 entries per inspected parent. No telemetry, writes, network,
shell dispatch, permissions or credential access. Not hardened against
concurrent hostile directory replacement; do not use on untrusted mutable
trees. Do not place private manifests or documents in a public repository.

Mesh development qualification: [Mesh PR #151](https://github.com/GoreeCloud/mesh/pull/151)
merged at `247f7c9bbd9549b0c96af12d3a9f377ff52f12a4`. Its exact
protected UCLI source pin passed synthetic clean, drift, recovery, denial,
and malformed-receipt checks. The capability registry marks only the
synthetic status/time projection development-qualified. The caller cannot
select paths or manifests; local CLI argument names do not authorize remote
execution. Injected fixture grants are not live Identity, GoreeShield or
Wardveil policy. A production adapter still requires operator-bound immutable
configuration, actual policy enforcement, bounded asynchronous transport,
freshness, outage and recovery qualification. No automatic tool registration,
network listener, deployment, scheduler or remote execution is enabled.
