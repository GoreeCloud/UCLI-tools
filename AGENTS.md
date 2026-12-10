# UCLI engineering agent instructions

UCLI owns reusable GoreeCloud CLI capabilities, including Documentor and ADM. See README.md, docs/CAPABILITY-POLICY.md and docs/CAPABILITY-REGISTRY.md. The founder's authoritative OpenCloud Directive and AI Engineering and Documentation Standard govern authorized work; this public implementation reference does not grant tool or deployment permission.

- Review the command registry, existing code and module boundaries before implementing. Extend existing modules; do not recreate standalone products.
- Keep commands local-first, bounded, structured, least-privilege and safe by default. No automatic network, credential discovery, privilege elevation, arbitrary command execution or data export. Mutations require explicit application and appropriate recovery.
- Every new command needs a registry descriptor, tests, a documented versioned scoped Mesh contract and actual qualification before integrated release. Do not label a local fixture or static catalog as a qualified connection.
- Use Python 3.10+ standard-library core; review dependencies and preserve module-specific build, license, signing and release contracts.
- Run `python3 -B -m unittest discover -s tests -v` from repository root for core changes; run relevant module checks for module changes. Verify exact-head required Linux, Windows, macOS and applicable module CI; do not bypass failures or skipped jobs.
- Test positive, negative, boundary and authorization cases. Protect private data; use synthetic fixtures; never paste private logs or secrets into public records.
- Update applicable README, capability documentation and tests in the same protected PR. Record exact commit and real test outcomes; distinguish source, tested, merged, Mesh-qualified, released and installed. Respect existing release gates and document gaps.

The repository registry is discovery metadata, not a remote execution authorization. All applicable MIPS requirements remain in force.
