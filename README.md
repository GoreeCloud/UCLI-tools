# Ultimate Command Line Tools (UCLI)
**One command. Many capabilities.**

Early alpha: a modular, local-first CLI suite for file operations, diagnostics, automation and system administration. Python 3.10+; standard library only. No telemetry, network calls, privilege elevation or background services. Development source, not an official release.

## Run from source

    python3 -m ucli --help
    python3 -m ucli file hash example.txt
    python3 -m ucli file usage .
    (set -C; python3 -B -m ucli file manifest /trusted/tree > /private/outside-tree/manifest.json)
    python3 -B -m ucli file verify-manifest /trusted/tree /private/outside-tree/manifest.json
    python3 -m ucli file copy example.txt new.txt
    python3 -m ucli file copy example.txt new.txt --apply

All results are JSON. Copy previews by default, uses exclusive creation with --apply, and never overwrites. Inspect partial copies manually if interrupted. No promise of atomic or transactional copy. Do not run the alpha on untrusted or concurrently modified directory trees; pathname race protections and complete platform qualification remain pending. File scans skip symlinks and special files, report logical sizes (not allocated storage), and bound entry and hashing counts. Duplicate results are candidates, not deletion authorization; hard links may appear. Recovery manifests list relative regular-file names and SHA-256 digests, with a 10,000-entry, 256 MiB aggregate hashing and 4 MiB JSON limit. Keep the manifest outside the scanned tree in owner-only storage; the POSIX example uses shell no-clobber and requires an already private parent directory. Inspect and discard any partial output after failure; no paths from a supplied manifest are opened. Links and special entries are rejected. Verification reports missing, added and changed files and exits 1 on differences or errors. This is not an atomic snapshot, a signature, a metadata backup or proof of trusted provenance; empty directories, modes and ownership are not covered. Do not use on changing or hostile trees. Mesh connection remains unqualified. JSON format prints to stdout only. Linux memory support is platform-specific.

## Credential entry naming (development candidate)

Use only invented or non-sensitive service and scope labels, never a password, token, key, account identifier, private URL, or other secret. Arguments and output may be visible to shell history, other processes or logs.

    python3 -B -m ucli credential name "Example Service" api-token "Read Only"
    python3 -B -m ucli credential name "Example Backup" recovery-passphrase -

The command recommends a human-readable vault entry name without creating or accessing any vault entry. See [credential naming](docs/CREDENTIAL-NAMING.md) for purpose codes, independent recovery guidance and qualification boundaries. Mesh qualification is limited to fixed synthetic status/time projection; no remote label inputs, vault access or production authorization.

## Tests

    python3 -m unittest discover -s tests -v

## Planned architecture

A stable command registry; per-domain modules; platform adapters; policy and operation-plan engine; rollback journal; opt-in private audit; versioned plugin permissions; structured output; API/MCP adapters through GoreeCloud Mesh. Integrate GoreeShield privacy, Wardveil security, GoreeCloud Identity authorization and shared GoreeCloud UI terminal accessibility. Reuse compatible existing Files, System Manager, Uninstaller, CLI Documentor and CLI-ADM interfaces instead of replacing them. The capability registry identifies individually qualified development Mesh contracts and their exact scopes; no production integration is claimed. See [roadmap](docs/ROADMAP.md).

License: [MIT](LICENSE) for original UCLI source; separate third-party rights apply.

## Integrated UCLI modules

- [UCLI Documentor](tools/documentor/README.md) — document authoring, conversion and scoped MCP. Run `python3 -m ucli documentor --help`.
- [UCLI ADM](tools/adm/README.md) — advanced downloads, queues, verified resume and scoped MCP. Build in `tools/adm` with `GOPROXY=off go build -trimpath -o gc-adm .`, then run `python3 -m ucli adm version` from the repository root.

Module-specific version numbers, package names, release-signing identities and legacy executable entry points are compatibility identifiers, not separate product ownership. No implicit installation, download, network access or command execution occurs on root help.

## UCLI-first operations

Use UCLI tools every chance possible during authorized GoreeCloud work.
Discover and verify suitable capabilities before selecting alternatives;
record necessary fallbacks and develop reusable gaps within UCLI.
See [mandatory UCLI-first tool selection](docs/CAPABILITY-POLICY.md#mandatory-ucli-first-tool-selection).
Local development use never implies production or remote authorization.

## Mandatory development policy

New CLI-solvable GoreeCloud capability gaps belong in UCLI and require scoped Mesh connection qualification. See [mandatory capability-gap development and Mesh integration](docs/CAPABILITY-POLICY.md).

## Capability discovery

The local JSON [capability registry v1](docs/CAPABILITY-REGISTRY.md) lists command metadata and Mesh qualification gaps without executing tools or granting access. Use `python3 -B -m ucli capability list`, `capability show <id>` or `capability gaps`.

## Native Linux sandbox (development candidate)

Run `ucli sandbox status` or `ucli sandbox run -- true`. Uses system Bubblewrap and a verified systemd user cgroup v2 service; fails closed when unavailable. Reviewed local code only, no host workspace or remote execution. See [sandbox](docs/SANDBOX.md) for limits and qualification.

For reviewed non-secret curated inputs, use `ucli sandbox workspace /absolute/private/workspace -- cat example.txt`; the source is copied, never mounted directly. See the sandbox limits before use.

For bounded reviewed Python fixtures, `ucli sandbox python-check ROOT` checks syntax without imports and `ucli sandbox python-test ROOT` runs offline standard-library unit tests. See docs/SANDBOX.md for limitations.

For reviewed small pure-Python wheels, `ucli sandbox wheel-check ROOT` checks a restricted offline wheel format and SHA-256 RECORD consistency without installing or importing it. This is not provenance or malware verification.

Reviewed bounded stdout bytes can be exported using `ucli sandbox export --apply ROOT /absolute/private/output/result.bin -- cat fixture.bin`; omit --apply for preview. No live destination mount, overwrite or automatic execution of exported data.

Use `ucli sandbox monitor` for a one-shot aggregate local lifecycle snapshot, without running a payload or performing repairs.

For tiny reviewed dependency-free flat Python fixtures, `ucli sandbox wheel-build ROOT DESTINATION --apply` generates a deterministic bounded wheel without importing source or running build hooks. Omit --apply to preview; independently inspect with wheel-check.

## Crypto readiness foundation (development candidate)

Offline role-specific algorithm reference and Python TLS runtime metadata: `ucli crypto inventory`, `ucli crypto classify key-establishment X25519MLKEM768`, `ucli crypto runtime`. These do not probe deployed security or establish compliance. Use only public algorithm identifiers. See [scope and Mesh qualification gates](docs/CRYPTO-READINESS.md).
