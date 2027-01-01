# Headless wiki audit in GoreeCloud Drive (development)

Linux owner-local only. Reuses the enrolled, verified gc-services 0.3.17-dev helper,
the UCLI wiki parser/bounds, and an explicit approved baseline. No new endpoint,
credential, shell command selection or write route.

`python3 -B -m ucli wiki audit-drive PRIVATE_CONFIG`

Private owner-only mode-0600 regular config and manifest, no symlinks or hard
links. Config schema version 1: dav_root (exact approved
`/dav/spaces/SPACE`, one whole Drive), manifest (absolute path), manifest_sha256
(approved SHA-256 of manifest bytes), helper_sha256 (reviewed SHA-256 of
existing owner-only mode-0700 `$HOME/.local/bin/gc-services`).
Verify actual helper source/provenance and pin independently; a hash alone is
not review. Use an owner-controlled quiescent environment. The command verifies
helper hash and exact version, never obtains or prints credentials.
The manifest uses existing wiki schema and entries AI-OS/CATEGORY/FILE.md only.

Only list/snapshot are called. Validate exact listing and snapshot schemas,
size, hash, inventory, link scope and UTF-8. Never inspect links from drifted
bytes or download unexpected entries. Root-relative approved link targets are
checked via scoped parent inventories, not content retrieval. Recheck wiki
category inventories after reads; not an atomic server snapshot or semantic
Markdown/anchor check. Output aggregate counts only. Exit 0 on complete clean
audit, 1 on drift/refusal. No stale success on outage.

Limits: sequential helper calls, 25s per transfer, 240s audit deadline plus
5s version check, 1024 calls, 256 cached parent lists, existing file/link/byte
bounds; Linux child file/core limits; private temporary files removed on
normal exit/handled errors. Forced kill or host failure may leave private
temporary files; review before cleanup. No cgroup CPU/memory cap or
hostile-concurrency guarantee. Trust the local reviewed helper and authorized
server; no automatic baseline renewal. No timer or live Mesh execution.
The distinct headless capability is development-qualified only for the
synthetic status/time projection admitted by [Mesh PR #153](https://github.com/GoreeCloud/mesh/pull/153)
at `6c9971ba39140975ff2ed4f0809c025ff793ad5a`, with actual protected UCLI
source `5f85a68c1c5bf0aab7b08267c9b90f65cb428213` and a disposable synthetic
helper. The contract rejects caller config, paths, manifests and commands.
Fixture grants do not establish live Identity, GoreeShield or Wardveil
policy enforcement. No production authorization, remote execution, live
transport or scheduler is enabled by registry metadata.

The reconciled gc-services 0.3.23-dev helper is admitted explicitly; older 0.3.17/0.3.18 development versions remain accepted for compatible installations. A version string is never sufficient: the configured exact SHA-256, owner-only file checks, subprocess limits and scoped readback are mandatory. Coordinate the helper, artifact publisher and integrity monitor pins and preserve rollback before installation. Unreviewed intervening versions are not automatically accepted.
