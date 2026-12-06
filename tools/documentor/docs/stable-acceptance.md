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

For new UCLI builds, independently download the exact same-run wheel from
GoreeCloud/UCLI-tools. Verify its SHA-256 using UCLI file hash and select
the attestation bundle for the exact intended protected-main commit,
artifact subject and CI invocation. Verify the selected Sigstore bundle
using the reviewed Cosign verifier:

    cosign verify-blob-attestation --bundle EXACT_BUNDLE.json --certificate-identity https://github.com/GoreeCloud/UCLI-tools/.github/workflows/documentor.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-github-workflow-sha EXACT_MAIN_COMMIT --type slsaprovenance1 EXACT_WHEEL

Use existing authenticated GitHub CLI for artifact retrieval and bundle
discovery. This is the verified alternative to older gh installations
without attestation support. Historical migrated releases must retain
their original standalone workflow identities and source commits; never
substitute the UCLI identity for historical provenance. Verify exact
artifact contents and isolated installation before distribution. The
licensing evidence in [qualification/LICENSING.md](../qualification/LICENSING.md)
distinguishes the core wheel from separately distributed optional
dependencies and system tools. No attestation or successful test waives
the remaining release gates.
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

## Verified distribution checkpoint and static UI adoption

v0.19 protected main 280c54c9cbf02a3c0220cf58a7c45b9b22642c52 passed
post-merge CI 46871183415. Its wheel SHA-256 is
41e1e90e12b7a02bc00fe9b327d7a8ac980ae3ce3bf4c14534f9e3ddd2e1e07e.
An isolated official gh 2.106.0 verified repository, signer workflow,
source ref, exact source digest and GitHub-hosted runner, followed by
offline clean installation and document creation/readback. The previously
verified v0.18 wheel also passed modified-artifact and wrong-source denial.
The system gh version was not changed. Permanent release publication and
newer-version provenance verification are separate gates.

v0.20 HTML/EPUB exports reuse the verified GoreeCloud UI frozen web
foundation token subset at commit 31513cd3fd72c760b4540cd864fd0e0d87446d95,
src/tokens.css SHA-256 ce3a5dacbce5d6bd380f83e94b56fd191f5a2db45f7adb3289645c7e6e078bbc.
See documentor/style_profile.py. Fixed local values and contrast/semantic
metadata checks establish limited static-document UI adoption; do not
claim complete UI integration or accessibility certification. The canonical
UI authority owns token changes. No other MIPS gate is waived.

v0.21 extends the pinned UI profile to ordinary rich DOCX and ODT print
derivatives with native color, body-size and proportional line-height
mappings. Managed v1 renderer remains frozen; member digest regression
checks protect the previous format. Independent reader and headless
rendering checks remain required. EPUBCheck qualification now includes
explicit French and Traditional Chinese language metadata fixtures.

v0.21 protected main 84f3fe694e3aaf3a9170830d57e92155d61664c6 passed
CI 46874282555 including main-only provenance. Independently verified
wheel SHA-256 247daa20d88813f16eedd73e0df0dfca5d076b966ec495097b376a9fe56d15e5,
exact repository/workflow/ref/commit and hosted runner, clean offline
install. Permanent v0.20 development prerelease is published and its
asset readback was byte-identical. Neither is Stable.

v0.22 extends the frozen UI profile to ordinary native workbook/deck
distribution exports. Independent reader assertions cover text, header,
background and spacing values; managed v1 package member digests remain
unchanged. LibreOffice qualification remains required. This does not waive
applicable MIPS, independent off-host recovery or assistive-technology
acceptance. Mesh contract PR #61 remains draft; Identity repository lookup
remains unavailable. No production authorization or backup policy changed.

v0.23 strengthens recovery qualification: create a disposable synthetic
encrypted repository, disconnect, copy its complete file inventory, use a
fresh cache and read-only connection to the replica, verify the snapshot,
restore all managed documents and encrypted history, and compare both
repository copies against the original SHA-256 inventory. Restore each
original managed revision byte-for-byte. Optional --core-only explicitly
omits PPTX on hosts without the presentation dependency; this is not full
four-format qualification. No production repository or key is accessed.
A local replica is not independent off-host custody or disaster recovery.

The required desktop engine job adds a long-title/six-line slide fixture
and checks complete expected text and 12pt page bounds using Poppler
word boxes. This is a bounded synthetic automated rendering check, not
general presentation layout, visual approval or screen-reader acceptance.
The structured dependency environment now also runs the frozen-renderer
profile tests with python-pptx present.

v0.23 protected main c08b72c570aacc43bc5365397a691899722fb9c9
merged after required CI 46876129628 passed all nine independent Office
rendering fixtures, including complete boundary-case slide text and 12pt
page margins. Separate laptop and VPS synthetic read-only replica tests
passed (four and three managed formats respectively); no cross-host
transfer or independent production key custody was qualified. Main
post-merge CI 46878077024 requires final verification.

v0.24 adds a revision-pinned read-only local Markdown accessibility
structure review. Reports counts only, no document content, and does
not claim accessibility certification. Applicable MIPS, production
recovery and human assistive-technology acceptance remain unresolved.

v0.24 protected main 727f10496dadd166ae8a59b610f58c0f7bef7764
merged after required CI 46878428281 passed. v0.23 main CI 46878077024
passed and its signed wheel was independently verified and installed
offline (SHA-256 bdb8b92090dd95980f568b907daf0905a09e5ba74ad1128c5c12d58d01837534).
v0.25 hardens helper transport resource limits before release, including
oversized, stalled, invalid UTF-8, nonzero and descendant-held-pipe
synthetic subprocess tests. No production access policy changes.
