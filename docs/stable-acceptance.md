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

## Distribution qualification candidate

The CI build uses the existing offline reproducibility, RECORD digest, clean
install, upgrade and uninstall tests. Only a successful protected-main push
may upload the exact tested wheel and invoke the separate GitHub attestation
job. That job downloads only the same-run artifact, does not check out or
execute project code, and has narrowly scoped short-lived OIDC and attestation
permissions. No signing key, private document, PyPI publication or release tag
is created. Actions are pinned to verified upstream commits. GitHub public
repository provenance is a signed Sigstore statement, not a guarantee of code
safety or an independently trusted owner signing key.

Before release, independently download the exact wheel and verify its
attestation using a reviewed GitHub CLI with attestation support:

    gh attestation verify WHEEL --repo GoreeCloud/cli-documentor --signer-workflow GoreeCloud/cli-documentor/.github/workflows/ci.yml --source-ref refs/heads/main

Verify that the provenance source digest matches the intended protected main
commit, inspect the wheel digest and install into an isolated venv. The
current laptop gh 2.45.0 lacks the attestation command. Until actual generation
and independent verification succeed, distribution acceptance remains pending.
See https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations

## Local scope and recovery qualification

v0.19 makes explicit exact path grants mandatory for local stdio MCP launch
(1–32 distinct paths); all mutation sessions require a separate explicit
write subset. This is a deliberate tightening of the previous launch
contract. Owner-local direct CLI operations remain available. Independent
SDK clients using explicit scopes need no change; old broad configurations
must be narrowed. Tests reject absent, duplicate, excessive, traversal
and mismatched grants, and verify both read-granted-but-not-writable and
ungranted destinations cannot be created.

The optional Kopia drill now covers managed DOCX, ODT, XLSX and PPTX,
using a disposable local encrypted repository, an independent synthetic
history key, full snapshot verification, eight matching file digests and
byte-exact restoration of all four original revisions. Run with the
reviewed recovery and presentation dependencies and existing verified
Kopia binary. It is not production enrollment or independent off-host
key custody.

MIPS evidence must be evaluated by the corresponding platform authorities:
local scope and content minimization support GoreeShield; package and
recovery validation support Wardveil; standard MCP and guarded OpenCloud
bridge support Mesh integration. These are application controls, not a
claim of completed integration with the GoreeShield/Wardveil/Identity/UI
platforms. Hosted transport stays disabled pending its authorization.
