# Documentor metadata validation

| Document control | Value |
| --- | --- |
| Internal document revision | rev.9 |
| External document version | 0.1.0-dev |
| Last edited | 2026-12-26T10:10:00Z |
| Status | Development candidate; not a release |

## Local CLI

Use an explicit owner-controlled workspace and exact SHA-256 digest from a trusted source.

    ucli documentor --root PRIVATE_WORKSPACE check-metadata DOCUMENT.md --expected SHA256
    ucli documentor --root PRIVATE_WORKSPACE check-metadata DOCUMENT.md --expected CURRENT_SHA256 --previous PREVIOUS.md --previous-expected PREVIOUS_SHA256

The command reports field status and, optionally, a transition verdict without returning document content or metadata values. Exit 0 indicates a supported structural pass or verified transition between the two supplied snapshots; exit 1 indicates a failing or unsupported check, or a refused read. It does not certify that the timestamp corresponds to a real historical save, the previous snapshot is authentic, or a document is otherwise compliant.

The initial profile supports explicit two-column Markdown document-control tables preceding the first body heading, numeric internal revisions (including rev.N and dotted numeric schemes for syntax only), and ISO 8601 timestamps with seconds and a known timezone offset. Fenced examples and body tables do not satisfy the requirement. LF and CRLF are accepted for this read-only operation. Legacy schemas outside the supported profile require human review; they are not automatically corrupt or safe to rewrite. Transition validation requires the same sequential integer scheme, an increment of exactly one and a strictly advancing timestamp for changed bytes. Identical bytes with valid metadata pass without advancing. Dotted numbering transition policies remain unqualified. Digest matching and owner-local path controls are reused from the existing workspace.

## Boundaries and follow-up

The check is an opt-in CLI for explicitly selected snapshots, not a recursive scanner, external edition validator, remote production API or production enforcement policy. It creates no document or snapshot and does not replace the manifest-based wiki audit. Issue #47 tracks broader authoring and legacy schema support, scoped Mesh admission and remaining qualification. Never expose private contents or receipts through public CI. Existing write and recovery paths are unchanged.

## Controlled local body edits

The separate opt-in command supports a strict Markdown profile with uniform LF or CRLF: one H1, a control table immediately below it whose heading is `Document control` or `Field`, exactly one canonical rev.N, external edition and last-edited row, a blank line, and a body. A body that begins with an H2 must keep one there. Existing documents may be up to 1 MiB; new documents and replacement texts stay within 512 KiB. A result with a second control table is refused in the preview. Unsupported or ambiguous profiles are refused. The input patch is a private JSON array of 1–32 exact body-only old/new replacements.

    ucli documentor --root PRIVATE_WORKSPACE metadata-patch DOCUMENT.md --expected SOURCE_SHA256 --patch-file PRIVATE_PATCH.json
    ucli documentor --root PRIVATE_WORKSPACE --history metadata-patch DOCUMENT.md --expected SOURCE_SHA256 --patch-file PRIVATE_PATCH.json --apply --expected-plan REVIEWED_PLAN_SHA256

Preview is read-only. Apply requires the preview's plan digest, current source digest and explicit private recovery history. For sensitive sources, use the existing encrypted history-key option rather than plaintext history. The plan binds the exact path, source and planned content; timestamp is generated in UTC at the controlled save, not copied from the preview. The editor requires a strictly advancing clock, increments rev.N once, preserves external edition, saves and checks the original snapshot, and verifies exact new bytes after the write. A net no-op leaves revision, timestamp and history unchanged. Cooperating clients are serialized by existing workspace locks; this is not a distributed transaction or protection against hostile concurrent writers. On ambiguous failure inspect current bytes and recovery before retrying. Do not use on immutable evidence or unreviewed live mounts. Mixed-ending, BOM and lone-CR writes, metadata/header edits, alternate schemas, remote authoring and API/MCP/Mesh admission remain unqualified. Existing general-purpose authoring commands are unchanged; this is not mandatory enforcement across all writers.

## First controlled baseline for an existing document

    ucli documentor --root PRIVATE_WORKSPACE metadata-init DOCUMENT.md --expected SOURCE_SHA256 --edition 1.0.0
    ucli documentor --root PRIVATE_WORKSPACE --history metadata-init DOCUMENT.md --expected SOURCE_SHA256 --edition 1.0.0 --apply --expected-plan REVIEWED_PLAN_SHA256

The edition above is illustrative; the operator must supply an explicitly reviewed edition and verify that the document has no established internal numbering or prior metadata to preserve. The narrow supported source is LF UTF-8 Markdown containing an H1, a blank line and an H2-led body, without recognized existing document-control markers. Possible legacy metadata, even in the body, causes conservative refusal; unsupported sources require manual reconciliation. Preview binds source bytes, exact path and edition. Apply requires private recovery history (prefer encrypted history for sensitive material), records rev.1 as the first controlled baseline, assigns the actual save-time UTC timestamp, preserves the existing title and body, and verifies the original snapshot and final bytes. This is not a historical edit date or evidence that no earlier version existed. No automatic initialization of an entire directory, remote mutation, or approval bypass. After initialization the supported document is eligible for the separate metadata-patch command. Do not retry an uncertain write; inspect persisted state and recovery first.

## Create a new controlled Markdown document

    ucli documentor --root PRIVATE_WORKSPACE metadata-create DOCUMENT.md --edition REVIEWED_EDITION --text-file PRIVATE_SOURCE.md
    ucli documentor --root PRIVATE_WORKSPACE metadata-create DOCUMENT.md --edition REVIEWED_EDITION --text-file PRIVATE_SOURCE.md --apply --expected-plan REVIEWED_PLAN_SHA256

The command reuses the strict LF H1/H2 source profile and explicit edition validation from initialization. Preview creates nothing and returns a plan digest bound to the exact destination, source bytes and intended metadata. Apply requires that reviewed digest, refuses any existing entry (including a dangling symlink), and uses the workspace's atomic create-if-absent primitive. It assigns rev.1 and a UTC save-time timestamp, validates the resulting metadata and independently reads the exact saved bytes back. Source content is not emitted or changed. Keep the original reviewed input securely; there is no prior destination revision to snapshot. Subsequent controlled edits require private recovery history. Existing creation commands are unchanged; no remote creation, automatic migration or broad enforcement is admitted. On failure, inspect the destination before retrying, especially after a possible completed write.

## Recover an earlier body without rewinding document control

    ucli documentor --root PRIVATE_WORKSPACE --history metadata-restore DOCUMENT.md --expected CURRENT_SHA256 --snapshot HISTORICAL_SHA256
    ucli documentor --root PRIVATE_WORKSPACE --history metadata-restore DOCUMENT.md --expected CURRENT_SHA256 --snapshot HISTORICAL_SHA256 --apply --expected-plan REVIEWED_PLAN_SHA256

Select the snapshot using the existing revision inventory; use the established history mode and key where encrypted. The command reads a digest-verified same-path snapshot in private history; both current and historical documents must satisfy the strict controlled profile with identical uniform line-ending style. Except for identical bytes, the snapshot must have an earlier internal revision and timestamp. This is a consistency check, not proof of historical provenance or authorization. Preview binds the current bytes, exact destination, snapshot and proposed recovered body without writing. Apply requires the exact reviewed plan and preserves the current title, external edition and other control rows; only the historical body is recovered. A changed body advances rev.N and receives a new UTC save-time timestamp. Identical bodies are no-ops. Current bytes are preserved in verified private history before writing; the selected original snapshot is not modified. The result identifies both source snapshot and new revision, and exact persisted bytes are verified. Corrupt, wrong-path, unsupported, nonhistorical or stale inputs fail closed. Existing exact-byte restore is unchanged; use controlled restoration for a new governed edit, not to replace immutable evidence. Remote mutation, mixed-format restoration and cross-line-ending restoration remain outside this profile.

## Uniform CRLF preservation for controlled local patch and restore

Existing canonical Markdown with uniform CRLF is now accepted by metadata-patch and metadata-restore without changing its line-ending convention. The source digest and recovery snapshot cover original bytes. Parsing and exact body anchors use logical LF; write JSON old/new strings with LF (not CRLF). The reviewed plan binds the serialized planned bytes with the original line-ending convention. The final UTF-8 byte count is bounded, the saved timestamp and revision transition validated, and exact saved bytes independently checked. Restoration requires the historical snapshot to have the same line-ending convention as current content. Identical bodies remain byte-identical no-ops. Mixed endings, lone CR, BOM-prefixed controlled documents, unsafe controls and cross-style recovery refuse; no conversion is performed. New creation and first initialization still require LF. This is separate from cloud bridge issue #42 and PR #45; neither cloud nor general-purpose write paths are changed here.

## Opt-in scoped MCP and loopback HTTP preview

    ucli documentor --root PRIVATE_WORKSPACE mcp --metadata-tools --allow-path DOCUMENT.md --allow-path PREVIOUS.md
    ucli documentor --root PRIVATE_WORKSPACE http-preview --metadata-tools --allow-path DOCUMENT.md --allow-path PREVIOUS.md --token-file PRIVATE_TOKEN_FILE

The opt-in exposes document_check_metadata only as a read-only tool, with required string path and expected digest and optional paired previous and previous_expected strings. Both current and previous paths must have exact read grants before either file is opened. The existing bounded checker returns structural field status and transition verdict, not document contents, timestamps or revision values. The optional comparison is not proof of historical provenance. Default tool lists remain unchanged. Existing MCP request validation, path constraints and loopback-only HTTP preview authentication apply; no write tools are added. The HTTP preview is an experimental local MCP transport, not a production API or OAuth resource server: never proxy or expose it beyond loopback. No Mesh or MIPS operational admission is implied. Metadata-specific mutations are available in the separately opted-in controlled-only stdio session described below. Use the existing owner-only preview token provisioning procedure, without embedding secrets in command arguments, receipts or documentation.

## Controlled-only MCP stdio mutations

    ucli documentor --root PRIVATE_WORKSPACE --history mcp --metadata-tools --metadata-writes --allow-write --allow-path DOCUMENT.md --allow-write-path DOCUMENT.md

For sensitive material prefer the existing encrypted-history mode instead of plaintext history. This mode requires metadata tools, explicit write mode, enabled private history, and matching exact read and write grants for every mutation target. Workflow tools cannot be combined with this mode. Ordinary create, replace, append, patch, restore, template and export mutations are excluded from its tool inventory; other sessions and CLI commands retain their existing behavior. Four tools are admitted: document_metadata_create (path, text, edition), document_metadata_init (path, expected, edition), document_metadata_patch (path, expected, edits), and document_metadata_restore (path, expected, snapshot_revision). All preview by default and require apply=true plus expected_plan matching the reviewed preview to mutate. Preview also requires write grants. The same native operations enforce bounded inputs, revisions, timestamps, recovery and readback. Plan digests bind intent; they are not human approval tokens or authorization credentials. Operators must independently review intent before apply. No HTTP write tool, cloud write integration, automatic policy enforcement across other sessions, production API or operational Mesh/MIPS admission is implied.
