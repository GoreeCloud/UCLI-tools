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
