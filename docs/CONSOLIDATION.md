# UCLI module consolidation
Founder decision 2026-12-06: Documentor and ADM are UCLI modules, not independent products. The sole source repository is GoreeCloud/UCLI-tools. Existing executable names and package/signing identities are transitional compatibility contracts.

Imported complete main trees with original ancestry: ADM 06b29b39c944eb15ebdfe6cafc500058c7b979ba; Documentor ce2d16a2d1a858f5181e5d350b4a094af9bc4957. Active module CI uses the monorepo paths; ADM release regression qualifies both historical and exact consolidated source (PR #9); all three post-merge workflows passed. Original refs, open work and historical release assets have been preserved. No stable release or production cutover implied.

## Legacy ADM draft preservation — 2026-12-06

The original standalone draft release candidate PR #14 remains unsigned and
unreleased. Its exact head 962bc98ea97f6d2ced4e8bc7c11cf69848618d7f is
preserved in UCLI tag archive/adm/branch/release/0.6.3-candidate. Eight
commits and 27 changed files were recorded, with 25 issue comments preserved
in owner-only evidence, together with original PR metadata, review records
and file/commit inventories. No review approvals or inline review comments
were present. The draft's remaining qualification is tracked by UCLI #3.
Do not cherry-pick the release candidate blindly, remove the dev version,
publish, sign or install without the existing acceptance gates.

The former license-reference draft PR #15 (head
60697e38bc1ac8500a122c9b55a74ca81ac32d3c) is preserved under
archive/adm/branch/docs/license-reference-20261205. Its single change is
carried forward as a relative license link in the UCLI ADM module README.
The original draft record, one commit and one changed file are preserved;
no discussion or review records existed. Both preservation snapshots have
a verified SHA-256 inventory. The following retirement checkpoint supersedes the prior pending status. No release promotion implied.

Both scoped ADM and Documentor development Mesh integrations are merged
(Mesh PRs #149 and #150). Production MIPS qualification remains outstanding.


## Verified retirement — 2026-12-06

The founder-authorized standalone repository deletions were executed using
GitHub CLI and independently confirmed by authenticated API HTTP 404 responses.
UCLI remains repository ID 1485687301 with protected main, all 45 archival refs,
three migrated Documentor prereleases and three open issues (#3, #4, #5).
The 40 remaining legacy pull requests and associated 50 JSON history records,
and all 94 legacy CI log ZIP archives, were preserved and independently
recovery-verified on two authorized hosts in owner-only storage. Historical
links may no longer resolve. Do not alter original signature identities.
All three migrated wheels were re-downloaded from UCLI after deletion and
verified using their original SLSA v1 Sigstore attestations, exact original
commits, GitHub Actions issuer and original workflow identity. No signing
or Stable release promotion occurred. External consumer coverage remains
limited to the verified audit scope; no production deployment occurred.
