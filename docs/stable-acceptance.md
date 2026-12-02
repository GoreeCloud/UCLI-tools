# Stable acceptance — owner-local Documentor

Founder decision, 2026-12-02: **ChatGPT and Claude connectivity is not required
for Stable release.** Provider-specific connector setup and any hosted agent
endpoint are separate optional future integrations. This does not remove local
CLI or standard MCP functionality, and it does not relax the mandatory
GoreeCloud platform requirements for applicable interfaces.

The initial release target is Linux owner-local CLI and explicit-scope stdio
MCP. The loopback HTTP preview is experimental and excluded from Stable
support; it must not be exposed or proxied. Production OAuth/Identity and Mesh
authorization for future remote transport remain mandatory before enabling
that transport. Existing applicable MIPS requirements remain in force.

## Acceptance checklist

| Gate | Evidence or requirement |
| --- | --- |
| Core correctness | Required CI, regression tests and exact revision, scope and no-overwrite tests |
| Local MCP | Independent official SDK protocol tests; no ChatGPT/Claude account needed |
| Document fidelity | Independent supported-format readers, generated Office rendering, PDF/EPUB validation; document supported limitations |
| Lifecycle | Offline reproducible build, clean install, upgrade and removal without workspace loss |
| Privacy and security | Scope checks, dependency review, recovery and corruption tests, applicable MIPS controls; no public transport |
| Authoritative storage | Verified owner-local OpenCloud CLI and guarded revision-pinned replacement; optional non-atomic creation excluded unless separately approved |
| Recovery | Verified local and Kopia restore; production enrollment, key custody and off-host recovery separately verified before relying on them |
| Distribution | Reviewed release provenance/signing and verified package installation |
| Acceptance | Evidence reviewed against applicable governing requirements; no automatic Stable declaration |

Advanced formatting, arbitrary imported binary editing, other OS platforms,
and hosted ChatGPT/Claude connectivity are not claims of the initial owner-local
product. Any change to other Stable gates must be explicitly reconciled with
governing requirements. Until qualification and acceptance are complete, the
version remains a development preview.
