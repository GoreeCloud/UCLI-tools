# Ultimate Command Line Tools (UCLI)
**One command. Many capabilities.**

Early alpha: a modular, local-first CLI suite for file operations, diagnostics, automation and system administration. Python 3.10+; standard library only. No telemetry, network calls, privilege elevation or background services. Development source, not an official release.

## Run from source

    python3 -m ucli --help
    python3 -m ucli file hash example.txt
    python3 -m ucli file usage .
    python3 -m ucli file copy example.txt new.txt
    python3 -m ucli file copy example.txt new.txt --apply

All results are JSON. Copy previews by default, uses exclusive creation with --apply, and never overwrites. Inspect partial copies manually if interrupted. No promise of atomic or transactional copy. Do not run the alpha on untrusted or concurrently modified directory trees; pathname race protections and complete platform qualification remain pending. File scans skip symlinks and special files, report logical sizes (not allocated storage), and bound entry and hashing counts. Duplicate results are candidates, not deletion authorization; hard links may appear. JSON format prints to stdout only. Linux memory support is platform-specific.

## Tests

    python3 -m unittest discover -s tests -v

## Planned architecture

A stable command registry; per-domain modules; platform adapters; policy and operation-plan engine; rollback journal; opt-in private audit; versioned plugin permissions; structured output; API/MCP adapters through GoreeCloud Mesh. Integrate GoreeShield privacy, Wardveil security, GoreeCloud Identity authorization and shared GoreeCloud UI terminal accessibility. Reuse compatible existing Files, System Manager, Uninstaller, CLI Documentor and CLI-ADM interfaces instead of replacing them. No integration is claimed yet. See [roadmap](docs/ROADMAP.md).

License: [MIT](LICENSE) for original UCLI source; separate third-party rights apply.

## Integrated UCLI modules

- [UCLI Documentor](tools/documentor/README.md) — document authoring, conversion and scoped MCP. Run `python3 -m ucli documentor --help`.
- [UCLI ADM](tools/adm/README.md) — advanced downloads, queues, verified resume and scoped MCP. Build in `tools/adm` with `GOPROXY=off go build -trimpath -o gc-adm .`, then run `python3 -m ucli adm version` from the repository root.

Module-specific version numbers, package names, release-signing identities and legacy executable entry points are compatibility identifiers, not separate product ownership. No implicit installation, download, network access or command execution occurs on root help.

## Mandatory development policy

New CLI-solvable GoreeCloud capability gaps belong in UCLI and require scoped Mesh connection qualification. See [mandatory capability-gap development and Mesh integration](docs/CAPABILITY-POLICY.md).

## Capability discovery

The local JSON [capability registry v1](docs/CAPABILITY-REGISTRY.md) lists command metadata and Mesh qualification gaps without executing tools or granting access. Use `python3 -B -m ucli capability list`, `capability show <id>` or `capability gaps`.

## Engineering evidence pilot

[Offline CI evidence validation](docs/EVIDENCE-CHECK.md) checks an explicitly supplied record against the expected commit and required check names. It does not authenticate provider evidence, authorize releases, or qualify the required Mesh adapter.
