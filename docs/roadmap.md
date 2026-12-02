# Development roadmap

This release is an owner-local development preview. Priorities for the next qualification phase:

1. Add native rich document structure (lists, tables, inline styles, sections, metadata, page templates) with safe, lossless editing for more Office files and a tested compatibility corpus. Preserve unknown elements or reject unsafe writes. Extend the implemented opt-in local snapshots and restore with reviewed retention/export, identity-bound recovery, encryption and off-host backups.
2. Improve PDF Unicode coverage, accessibility/tagging, embedded font licensing, pagination and visual regression tests; evaluate PDF annotation, form filling and document conversion through existing Stirling PDF/Paperless-NGX where appropriate.
3. Integrate the OpenCloud revision-checked CLI/API rather than duplicate storage or bypass ETags. Define GoreeCloud Mesh, Identity, GoreeShield and Wardveil interfaces with explicit authorization, retention and audit policy.
4. Qualify official MCP SDK interoperability, current protocol revisions, real agent clients, scoped authentication and remote Streamable HTTP over private Mesh; no public unauthenticated endpoint.
5. Add templates, broader structured document patches (atomic text replacements and preview are implemented), local search and accessible document style profiles from GoreeCloud UI. Evaluate RTF, EPUB, spreadsheets and presentations individually.
6. Establish signed/verified packages, CI on supported Python/Linux distributions, dependency review, independent security checks, recovery tests, installation/update/removal and documented Stable acceptance.
