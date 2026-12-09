# Documentor metadata validation

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1.0-dev |
| Last edited | 2026-12-09T04:20:00Z |
| Status | Development candidate; not a release |

## Local CLI

Use an explicit owner-controlled workspace and exact SHA-256 digest from a trusted source.

    ucli documentor --root PRIVATE_WORKSPACE check-metadata DOCUMENT.md --expected SHA256
    ucli documentor --root PRIVATE_WORKSPACE check-metadata DOCUMENT.md --expected CURRENT_SHA256 --previous PREVIOUS.md --previous-expected PREVIOUS_SHA256

The command reports field status and, optionally, a transition verdict without returning document content or metadata values. Exit 0 indicates a supported structural pass or verified transition between the two supplied snapshots; exit 1 indicates a failing or unsupported check, or a refused read. It does not certify that the timestamp corresponds to a real historical save, the previous snapshot is authentic, or a document is otherwise compliant.

The initial profile supports explicit two-column Markdown document-control tables preceding the first body heading, numeric internal revisions (including rev.N and dotted numeric schemes for syntax only), and ISO 8601 timestamps with seconds and a known timezone offset. Fenced examples and body tables do not satisfy the requirement. LF and CRLF are accepted for this read-only operation. Legacy schemas outside the supported profile require human review; they are not automatically corrupt or safe to rewrite. Transition validation requires the same sequential integer scheme, an increment of exactly one and a strictly advancing timestamp for changed bytes. Identical bytes with valid metadata pass without advancing. Dotted numbering transition policies remain unqualified. Digest matching and owner-local path controls are reused from the existing workspace.

## Boundaries and follow-up

This is an opt-in CLI check for explicitly selected snapshots, not an automatic writer, recursive scanner, external edition validator, remote MCP/API operation or production enforcement policy. It creates no document or snapshot and does not replace the manifest-based wiki audit. Issue #47 tracks remaining revision-aware authoring, controlled timestamp assignment, legacy schema support, scoped Mesh admission and regression tests. Never expose private contents or receipts through public CI. Existing write and recovery paths are unchanged.
