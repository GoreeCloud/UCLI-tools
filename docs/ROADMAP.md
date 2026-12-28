# UCLI development roadmap

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 1.0.0 (first explicitly numbered edition) |
| Last edited | 2026-12-28T19:42:56+00:00 |
Founder-directed product vision: hundreds of independently testable commands on Linux, Windows and macOS where feasible. The historical alpha estimate of 20 leaves is superseded by the static source inventory. Use `ucli capability summary` for current core leaf and module descriptor counts; these are not installation, operational Mesh or release qualification counts.

| Phase | Scope | Planned utility target |
|---|---|---:|
| A | file inspection, conversions, archive safety, duplicate detection, safe writes | 70 |
| B | CPU, RAM, GPU, disk, cleanup plans, health and startup | 55 |
| C | process inventory, priority, safe lifecycle and services | 35 |
| D | package discovery, dependency health and reviewed transactions | 40 |
| E | networking, permissions, logs, inventory, diagnostics | 45 |
| F | declarative workflows, profiles, aliases, reports and scheduling | 40 |
| G | policy engine, repair plans, rollback, plugins, dashboards | 35 |

Targets are planning estimates, not implemented counts. Gate each command on platform capability, scope, bounded resource use, privacy, stable exit status, deterministic tests and documentation. Mutating operations require explicit plans, risk checks and authorization; no privileged daemon by default. Secure deletion cannot be guaranteed on SSDs, snapshots or copy-on-write filesystems. Use provider recovery and qualified native adapters rather than raw device mutation. Plugin execution must be disabled until trust and isolation are validated. No automatic cleanup or process termination based on heuristics. Release only after platform runtime tests, package/signature verification and applicable GoreeCloud acceptance.

## Mandatory intake and release gate

Proactively implement CLI-solvable gaps in UCLI with qualified Mesh connections under the [mandatory capability policy](CAPABILITY-POLICY.md). Missing integration dependencies remain explicit blockers.

## Expanded long-term direction

The 320-utility allocation above remains an intermediate milestone. The
founder-directed December 10 expansion allocates 1,000 independent useful
utilities (not aliases, mock fixtures or implemented counts):

| Domain | Target |
| --- | ---: |
| Files, storage, archives | 100 |
| System and hardware | 80 |
| Networking and DNS | 75 |
| Developer and Git | 75 |
| Data and conversion | 70 |
| Security and identity | 65 |
| Documents and media | 65 |
| Server administration | 65 |
| Cloud and containers | 60 |
| Automation and workflows | 60 |
| Diagnostics and monitoring | 55 |
| Backup and recovery | 50 |
| Packages | 45 |
| Downloads and transfers | 45 |
| AI, MCP and integrations | 45 |
| Databases | 45 |
| Total | 1000 |

Prioritize stabilization and inventory, then shared SafeExec (reviewed
execution), ProofEngine (verified receipts), file/data/recovery, Documentor
and ADM, Universal Doctor, passwordless access and fleet intelligence,
owner-product adapters, accessible terminal UI, FlowEngine and Rewind
(qualified workflows and recovery), Universal Bridge (scoped CLI/API/MCP/SSH
and Mesh), optional AI, upstream regression tests and optional permission-
scoped ADM browser capture. Preserve existing syntax and product ownership.
Do not treat naming, static counts, or roadmap entries as implementation.

Every new capability must satisfy the existing capability policy. Use
established protocols and qualified libraries, no mandatory AI or network
for local commands, no default privileged daemon, no arbitrary remote
execution. No release or deployment implied.

The first cross-repository discovery consumer reviews a digest-bound Dev Tools static contract. Actual execution routing and Mesh remain unqualified.
