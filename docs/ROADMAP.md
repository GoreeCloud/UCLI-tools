# UCLI development roadmap
Founder-directed product vision: hundreds of independently testable commands on Linux, Windows and macOS where feasible. Current alpha implements 28 core leaf commands (including capability discovery, recovery manifests, wiki audit, headless OpenCloud wiki audit, credential naming and incident lifecycle validation); no destructive functionality or package changes.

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
