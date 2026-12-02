# Development roadmap

This release is an owner-local development preview. Priorities for the next qualification phase:

1. Extend explicit rich Office exports (native tables and inline styles implemented) with native list numbering, sections, metadata and page templates with safe, lossless editing for more Office files and a tested compatibility corpus. Preserve unknown elements or reject unsafe writes. Extend the implemented opt-in local snapshots and restore with reviewed retention/export, identity-bound recovery, encryption and off-host backups.
2. Improve PDF Unicode coverage, accessibility/tagging, embedded font licensing, pagination and visual regression tests; evaluate PDF annotation, form filling and document conversion through existing Stirling PDF/Paperless-NGX where appropriate.
3. Extend the implemented owner-local OpenCloud CLI and scoped MCP bridge (512 KiB paged read and guarded replacement); reuse the revision-checked adapter rather than duplicate storage or bypass ETags. Define GoreeCloud Mesh, Identity, GoreeShield and Wardveil interfaces with explicit authorization, retention and audit policy.
4. Qualify official MCP SDK interoperability, current protocol revisions, real agent clients, scoped authentication and remote Streamable HTTP over private Mesh; no public unauthenticated endpoint.
5. Extend the four built-in Markdown templates, broader structured document patches (atomic text replacements and preview are implemented), local search and accessible document style profiles from GoreeCloud UI. Qualify static RTF and EPUB exports with independent readers/validators; evaluate spreadsheets and presentations individually. Qualify separately consented OpenCloud non-atomic creation in a disposable owner-exclusive location.
6. Establish signed/verified packages, CI on supported Python/Linux distributions, dependency review, independent security checks, recovery tests, installation/update/removal and documented Stable acceptance.
