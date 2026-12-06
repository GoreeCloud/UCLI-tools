# Mandatory capability-gap development and Mesh integration

Founder directive — December 6, 2026.

Whenever authorized GoreeCloud work identifies a missing feature or tool that can reasonably be solved by a new CLI utility, proactively create, implement, test and maintain that capability in GoreeCloud/UCLI-tools. Extend an existing UCLI module where appropriate; do not create a standalone CLI product or repository. Reuse qualified native and third-party capabilities. Product-specific internal interfaces remain with their owning products; expose reusable tooling through UCLI.

Every new utility requires a scoped connection with [GoreeCloud Mesh](https://github.com/GoreeCloud/mesh). Define versioned capability discovery, inputs/outputs, permission and risk classification, data handling, health/failure behavior and an appropriate API, MCP or other approved adapter. Apply GoreeCloud Identity, GoreeShield, Wardveil and applicable GoreeCloud UI requirements. Deny by default, enforce authorization at both boundaries, minimize data, preserve offline operation when appropriate and never automatically expose services.

## Required acceptance checklist

- Verify the gap, existing capabilities, ownership and requirements before implementation.
- Implement the utility in UCLI, with consistent help, bounded resources, stable output and platform-appropriate tests.
- Define and qualify the actual scoped Mesh contract; test permitted and denied calls, malformed input, outage and recovery where applicable. Mutations need appropriate approval and recovery.
- Record source, exact syntax, safety, non-secret authentication mechanism, evidence and limitations in the authoritative OpenCloud CLI registry; synchronize related tasks and source records.
- Pass existing protected-branch, security, signing and release acceptance gates.

If an actual Mesh dependency is unavailable, implement safe local components, document the blocker and track connection qualification. A manifest, mock, README or synthetic fixture alone is not an operational connection. No production-ready claim or release waiver follows from this policy. It applies during authorized work and configured automation, not unrestricted background execution or expanded access.
