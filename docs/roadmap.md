# Development roadmap

This release is an owner-local development preview. Priorities for the next qualification phase:

1. Extend explicit rich Office exports (native tables and inline styles implemented) with native list numbering, sections, metadata and page templates with safe, lossless editing for more Office files and a tested compatibility corpus. Preserve unknown elements or reject unsafe writes. Extend the implemented opt-in local snapshots and restore with reviewed retention/export, identity-bound recovery, encryption and off-host backups.
2. Improve PDF Unicode coverage, accessibility/tagging, embedded font licensing, pagination and visual regression tests; evaluate PDF annotation, form filling and document conversion through existing Stirling PDF/Paperless-NGX where appropriate.
3. Extend the implemented owner-local OpenCloud CLI and scoped MCP bridge (512 KiB paged read and guarded replacement); reuse the revision-checked adapter rather than duplicate storage or bypass ETags. Define GoreeCloud Mesh, Identity, GoreeShield and Wardveil interfaces with explicit authorization, retention and audit policy.
4. Official MCP Python SDK 2.3.0 qualification passed modern and legacy stdio and authenticated loopback HTTP; keep the locked synthetic regression in CI. Founder decision (December 2, 2026): ChatGPT and Claude connectivity is not required for Stable. Qualify optional remote OAuth/Mesh and provider-specific clients separately before enabling them. Remote Streamable HTTP requires reviewed Mesh, Identity OAuth authorization and GoreeShield/Wardveil gates; never expose the preview.
5. Extend the four built-in Markdown templates, broader structured document patches (atomic text replacements and preview are implemented), local search and accessible document style profiles from GoreeCloud UI. Qualify static RTF and EPUB exports with independent readers/validators; evaluate spreadsheets and presentations individually. Qualify separately consented OpenCloud non-atomic creation in a disposable owner-exclusive location.
6. Establish signed/verified packages, CI on supported Python/Linux distributions, dependency review, independent security checks, recovery tests, installation/update/removal and documented Stable acceptance.

Identity authorization candidate: the independent read-only gate and synthetic tests are implemented; actual Authentik token issuance, trusted introspection normalization, Mesh policy integration and hosted OAuth remain unqualified. See [Identity integration acceptance](identity-integration.md).

Managed Office v1: explicit editable DOCX/ODT packages retain exact embedded Markdown and verify all members before edits; rich derivatives and arbitrary imports remain read-only. Independent python-docx/odfdo reader and UnRTF text extraction qualification passed; desktop Word/Writer visual rendering, e-reader visual acceptance, arbitrary Office editing and future format migration remain open.

Optional encrypted history and local synthetic Kopia snapshot/restore qualification implemented. Production backup enrollment, off-host restore, independent key custody and legacy migration remain open. EPUBCheck 5.4.0 independent synthetic validation passed; e-reader visual acceptance remains open.

Structured XLSX and PPTX export v0.11: JSON source workflow, native typed literal XLSX cells and editable PPTX text boxes (optional dependency). Independent openpyxl readback, same-library PPTX reopen and independent XML checks passed. Desktop visual rendering, accessibility, safe formula policy, advanced layouts, imports and full MIPS remain open.

Scoped workflows v0.12: custom text templates, explicit-path literal search and preview-first bounded batch export implemented in CLI and opt-in stdio MCP. No recursive search, index, remote workflow endpoint or transactional multi-file guarantee. Advanced style profiles, native binary editing, desktop visual qualification, production Identity and backup enrollment remain open.

PDF v0.13: bounded precomposed Latin/Greek/Cyrillic using trusted system fonts, deterministic output in the same environment, independent Poppler extraction, embedded-font and multipage raster-bound tests. Complex shaping, CJK/emoji, PDF/UA/tagging, human visual acceptance and designated Stirling PDF conversion integration remain open.

Safe spreadsheet extension: explicit calculation objects and native same-sheet bar/line charts, independent openpyxl cache/formula/chart checks; arbitrary formula expressions, cross-sheet dependencies and desktop visual qualification remain open.

Managed XLSX/PPTX v1: exact-source JSON editing, native regeneration, safe recovery and independent reader qualification. Offline reproducible wheel and clean-install qualification added; trusted signing/provenance, migration across renderer versions, visual acceptance and production MIPS remain open.

Recovery v0.16: explicit unverified managed-source candidate extraction and staged encrypted-history rekey to a separate empty private workspace; preserve original packages/keys/history and require review and independent live-file recovery before cutover. No automatic migration, in-place rotation, signing or production key retirement.

See [owner-local Stable acceptance](stable-acceptance.md) for the revised release scope and evidence gates. Hosted client integrations remain optional; all applicable MIPS requirements remain.

Managed structured compatibility: the independent LibreOffice test found prefixed OPC content-type/relationship XML incompatible with managed PPTX. Preserve generated default namespaces for new packages; exact legacy prefixed rendering remains recognized for read/edit/recovery. See LibreOffice bug 174364. Desktop checks remain mandatory.
