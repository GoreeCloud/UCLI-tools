# Headless OpenCloud wiki audit (development)

Linux owner-local only. Reuses the enrolled, verified gc-services 0.3.10 or 0.3.11 helper,
the UCLI wiki parser/bounds, and an explicit approved baseline. No new endpoint,
credential, shell command selection or write route.

`python3 -B -m ucli wiki audit-opencloud PRIVATE_CONFIG`

Private owner-only mode-0600 regular config and manifest, no symlinks or hard
links. Config schema version 1: dav_root (exact approved
`/dav/spaces/SPACE/GoreeCloud`), manifest (absolute path), manifest_sha256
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
Registry marks this distinct capability required-unqualified; the existing
local wiki audit's synthetic Mesh qualification does not transfer to it.
