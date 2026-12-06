# Mandatory capability-gap development and Mesh integration

Founder directive — December 6, 2026.

Whenever authorized GoreeCloud work identifies a missing feature or tool that can reasonably be solved by a new CLI utility, proactively create, implement, test and maintain that capability in GoreeCloud/UCLI-tools. Extend an existing UCLI module where appropriate; do not create a standalone CLI product or repository. Reuse qualified native and third-party capabilities. Product-specific internal interfaces remain with their owning products; expose reusable tooling through UCLI.

Every new utility requires a scoped connection with [GoreeCloud Mesh](https://github.com/GoreeCloud/mesh). Define versioned capability discovery, inputs/outputs, permission and risk classification, data handling, health/failure behavior and an appropriate API, MCP or other approved adapter. Apply GoreeCloud Identity, GoreeShield, Wardveil and applicable GoreeCloud UI requirements. Deny by default, enforce authorization at both boundaries, minimize data, preserve offline operation when appropriate and never automatically expose services.

## Mandatory UCLI-first tool selection

Founder directive — December 6, 2026: **Use UCLI tools every chance possible.**

During authorized GoreeCloud work, prefer a verified, suitable UCLI command
or module before an ad hoc script or direct alternative. Inspect the
installed version, relevant registry entry, command help, host, scope,
permissions, risk, resource limits and qualification. Use UCLI for safe
validation and readback as well as the primary operation.

If a capability is missing, unsupported, stale, blocked or unqualified
for the intended scope, use an approved native CLI/API or guarded service
interface only as necessary. Record the specific reason, alternative,
verified outcome and any reusable capability gap in the canonical CLI
registry. Follow the failure/remediation and mandatory capability-gap
development policies. Preserve explicit owner requirements, specialist
interfaces and authoritative storage access; do not force UCLI where
incorrect or unsafe. Local development use does not authorize remote
execution, production use or bypassing Mesh qualification, security,
approval, fleet deployment, sandbox or release gates.

## Required acceptance checklist

- Verify the gap, existing capabilities, ownership and requirements before implementation.
- Implement the utility in UCLI, with consistent help, bounded resources, stable output and platform-appropriate tests.
- Define and qualify the actual scoped Mesh contract; test permitted and denied calls, malformed input, outage and recovery where applicable. Mutations need appropriate approval and recovery.
- Record source, exact syntax, safety, non-secret authentication mechanism, evidence and limitations in the authoritative OpenCloud CLI registry; synchronize related tasks and source records.
- Pass existing protected-branch, security, signing and release acceptance gates.

If an actual Mesh dependency is unavailable, implement safe local components, document the blocker and track connection qualification. A manifest, mock, README or synthetic fixture alone is not an operational connection. No production-ready claim or release waiver follows from this policy. It applies during authorized work and configured automation, not unrestricted background execution or expanded access.
