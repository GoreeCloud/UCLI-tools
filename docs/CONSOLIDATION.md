# UCLI module consolidation
Founder decision 2026-12-06: Documentor and ADM are UCLI modules, not independent products. The sole future source repository is GoreeCloud/UCLI-tools. Existing executable names and package/signing identities are transitional compatibility contracts.

Imported complete main trees with original ancestry: ADM 06b29b39c944eb15ebdfe6cafc500058c7b979ba; Documentor ce2d16a2d1a858f5181e5d350b4a094af9bc4957. Active module CI uses the monorepo paths; ADM release regression currently exercises exact historical source. Monorepo source packaging and new provenance need separate qualification. Preserve open work, release assets and original refs before retiring old repositories. No stable release or production cutover implied.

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
a verified SHA-256 inventory. Legacy repository retirement still requires
consumer, recovery and provenance audit. No deletion or release implied.

Both scoped ADM and Documentor development Mesh integrations are merged
(Mesh PRs #149 and #150). Production MIPS qualification remains outstanding.
