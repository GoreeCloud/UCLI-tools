# Ultimate Command Line Tools (UCLI)

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 1.0.0 (first explicitly numbered edition) |
| Last edited | 2026-12-28T19:42:56+00:00 |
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

## Private incident lifecycle checks

Use `python3 -B -m ucli incident validate PRIVATE_RECORD.json` to check a bounded, sanitized incident record for required fields and event chronology. It never executes recorded commands or echoes record contents; a valid record does not prove that a fix happened. Mesh qualification is pending. See [incident lifecycle](docs/INCIDENT-LIFECYCLE.md).

On Linux, `incident retain SOURCE DESTINATION` previews exclusive private receipt retention; explicit `--apply` required to create a new file. See [retention safety and recovery](docs/INCIDENT-RETENTION.md).

On Linux, `incident observe PRIVATE_DIR ucli.text.json-check INPUT --apply` runs a single supported local check and retains a minimal open failure record. Preview omits --apply. See [observation scope and limitations](docs/INCIDENT-OBSERVATION.md).

On Linux, `incident extend PRIOR.json EVENT.json NEXT.json --apply` publishes a new validated follow-up snapshot without overwriting prior records; see [incident extension](docs/INCIDENT-EXTENSION.md).

On Linux, `incident verify-lineage PRIVATE_MANIFEST.json EXPECTED_SHA256` verifies the explicitly anchored incident snapshot sequence; see [lineage limits](docs/INCIDENT-LINEAGE.md).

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

Use `ucli file zip-audit ARCHIVE.zip` for a [read-only ZIP metadata preflight](docs/ZIP-AUDIT.md). It never extracts entries, exposes names, or certifies payloads.

The local JSON [capability registry v1](docs/CAPABILITY-REGISTRY.md) lists command metadata and Mesh qualification gaps without executing tools or granting access. Use `python3 -B -m ucli capability list`, `capability show <id>`, `capability gaps` or `capability summary` (static source counts, not installed readiness).


Use `ucli capability review-gaps PRIVATE_JSON REVIEWED_SHA256` for an [offline first-party capability-gap record review](docs/CAPABILITY-GAP-REVIEW.md). It checks bounded private records for completeness without verifying claims or creating work items. Mesh development qualification is fixed synthetic status/time only; it grants no private-record or remote execution access.

Use `ucli capability review-references GAP GAP_SHA SCOPE SCOPE_SHA RECEIPTS RECEIPT_SHA` for [offline scoped reference evidence review](docs/REFERENCE-EVIDENCE-REVIEW.md). It compares digest-bound, owner-reviewed identity observations, not live provider authentication or completion. The new command remains Mesh-required-unqualified.

## Crypto readiness foundation (development candidate)

Offline role-specific algorithm reference and Python TLS runtime metadata: `ucli crypto inventory`, `ucli crypto classify key-establishment X25519MLKEM768`, `ucli crypto runtime`. These do not probe deployed security or establish compliance. Use only public algorithm identifiers. See [scope and Mesh qualification gates](docs/CRYPTO-READINESS.md).

## Fleet verification, selection and managed launcher

See [development fleet lifecycle](docs/FLEET-VERIFICATION.md). Owner-local; no production launcher replacement or remote execution.

## ProofEngine digest evidence (development)

See [bounded file verification](docs/PROOFENGINE.md): `ucli file verify-hash PATH EXPECTED_SHA256` verifies a local file against an independently trusted digest. No provenance or execution authorization is implied.

## SafeExec advisory planning (development)

See [SafeExec](docs/SAFEEXEC.md) for digest-bound local copy preview and recheck. Neither command executes or authorizes a copy.

## Universal Doctor (development)

See [local resource observations](docs/UNIVERSAL-DOCTOR.md): `ucli system doctor PATH` reports advisory CPU count, filesystem and Linux memory observations without repairs.

## FlowEngine (development)

See [offline workflow review](docs/FLOWENGINE.md): `ucli workflow review PATH EXPECTED_SHA256` validates a bounded dependency graph without executing stages.

## Rewind (development)

See [offline recovery review](docs/REWIND.md): `ucli recovery review ROOT MANIFEST_PATH EXPECTED_SHA256` checks staged regular-file contents without restoring anything.

SafeExec reviewed-copy candidate: separate explicit local apply on Linux in a private workspace; see [scope and failure handling](docs/SAFEEXEC.md).

## Partition Atlas and Storage Forecast (development)

See [offline storage planning and Linux block observations](docs/STORAGE-PLANNING.md). No disk writes, filesystem resizing, remote authorization or release qualification.
### SandboxLab and BrowserLab (development preview)

See [file, document, data and time checks](docs/EVERYDAY-CHECKS.md) for `file secret-scan`, `repo secret-history`, `file tree-compare`, `file verify-sums`, `wiki links`, `text diff`, `text hidden-check`, `data` and `time convert`. All are local and read-only.

Use `ucli android-access start` to [connect Android Access on a USB phone](docs/ANDROID-ACCESS.md). The phone shows a one-time code and decides everything else.

Use `ucli artifact audit ROOT` for the [read-only artifact folder limit check](docs/ARTIFACT-LIMIT-CHECK.md). It counts files in each product folder and never changes anything.

Use `ucli artifact publish-plan` and `ucli artifact publish` to [upload a build within the three-file limit](docs/ARTIFACT-PUBLISH.md). Preview is the default; the oldest build goes to the Drive Trash.

See [reviewed local sandbox and headless-browser tools](docs/SANDBOXLAB-BROWSERLAB.md) for commands, security boundaries and qualification status.

Review independently pinned Dev Tools discovery metadata with [capability review-dev-tools](docs/DEV-TOOLS-CONTRACT.md); no execution or authorization is implied.
