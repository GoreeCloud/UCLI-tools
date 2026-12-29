# UCLI ADM — Advanced Download Management

**Product ownership:** This is a module of Ultimate Command Line Tools (UCLI), not a standalone product. Existing executable names remain compatibility interfaces.

**Development preview 0.6.3-dev — Linux.** Native, open-source, local-first download manager for general authorized file retrieval. [MIT](LICENSE) licensed. No hosted control plane, third-party download engine or external Go module dependencies in the native executable. A separate development-only SDK qualification module lives under qualification/mcp-sdk/.

## Build

Go 1.23 or later on Linux, using a maintained Go toolchain.

```sh
git clone https://github.com/GoreeCloud/UCLI-tools.git
cd UCLI-tools/tools/adm
go test -race ./...
CGO_ENABLED=0 go build -trimpath -o gc-adm .
./gc-adm version
```

## Use

Options precede URLs. Examples are illustrative, not live test endpoints.

```sh
./gc-adm get --threads 16 --out archive.zip https://example.org/archive.zip
./gc-adm get --jobs 4 --threads 8 --dir ./downloads --list urls.txt
./gc-adm get --rate-kib 2048 --retries 5 --out image.iso https://example.org/image.iso
./gc-adm get --sha256 EXPECTED_64_HEX_DIGEST --out image.iso https://example.org/image.iso
./gc-adm status image.iso
./gc-adm get --json --list - < urls.txt
./gc-adm get --progress --auto-chunk --max-mib 4096 --out image.iso https://example.org/image.iso
./gc-adm get --help
```

Create destination directories first. Repeat the same command, same URL and chunk size after interruption to reuse complete, hash-checked segments. Worker count may change. Without a valid strong ETag, or if the initial range probe is not supported, transfers use a full stream and restart from zero; malformed range responses fail closed. No unsafe partial resume. Changed object identity is refused rather than silently combined. Marked recovery directories reject unknown entries and clean up only recognized files; legacy segmented state migrates only under exact identity. Old unmarked nonempty stream state requires manual inspection. Inspect the owner-only OUTPUT.gcadm work directory before manually removing abandoned recovery state. Do not delete active work or download untrusted executable content without verification. Repeating a completed download will not overwrite it.

## Persistent queue

Use an explicitly chosen owner-only state directory (created automatically; its parent must exist). This is a foreground runner, not a daemon. Queue metadata contains original HTTPS URLs and local paths; protect the state directory and its backups. Query-bearing URLs are refused; use the direct stdin-list command for sensitive signed URLs. Priority is 0–9, larger first; jobs of equal priority retain insertion order for dispatch. Simultaneous jobs may complete out of order.

```sh
./gc-adm queue --state ./private-queue add --out first.iso --priority 8 https://example.org/first.iso
./gc-adm queue --state ./private-queue list
./gc-adm queue --state ./private-queue pause 1
./gc-adm queue --state ./private-queue resume 1
./gc-adm queue --state ./private-queue run --jobs 4 --threads 8 --progress --max-mib 4096
```

Ctrl-C stops the foreground runner and preserves recovery state. The queue is exclusively locked during execution; pause/resume/remove are offline queue actions. A failed job requires explicit resume. A crash with an existing destination results in an uncertain job, never an automatic completion claim. Inspect the output before removing the queue record or resuming. Removing a queue record does not delete the output or staged files. List output deliberately omits URLs and paths. Queue runs use fixed 8 MiB chunks to preserve restart identity.

Progress reports durable staged bytes for segmented downloads and bytes received for streams, with recent transfer rate and estimated time (unknown if size or rate is unavailable). Verification and assembly can take additional time. Progress goes to stderr, leaving JSON results on stdout. Auto-chunk chooses a deterministic size of 1–256 MiB targeting about 32 pieces; use the same layout option on restart. Workers are capped by the available segment count.

## Scoped local API and MCP

These interfaces are foreground stdin/stdout JSON-RPC sessions, not HTTP servers. The owner first enrolls exact HTTPS jobs in a private queue. Supply the existing queue directory, a canonical destination root and explicit job IDs when launching a session. The queue is exclusively locked during the session. No caller can choose arbitrary URLs or filesystem paths.

Read-only example:

```sh
./gc-adm api --state ./private-queue --root ./downloads --allow-id 1
./gc-adm mcp --state ./private-queue --root ./downloads --allow-id 1
```

For a write-enabled session, enroll each job with a trusted expected SHA-256 and explicitly allow starting it:

```sh
./gc-adm mcp --state ./private-queue --root ./downloads --allow-id 1 --allow-start --max-mib 1024 --jobs 2 --threads 4
```

The API exposes `adm/list`, `adm/start` and `adm/pause`. MCP supports the 2025-06-18 and 2025-11-25 handshake-era subset (initialize, initialized notification, ping, tools/list and tools/call). It advertises adm_list by default and adm_start/adm_pause only in write-enabled sessions. Legacy request metadata is accepted within a 4 KiB limit and ignored for authorization. A separate opt-in modern read-only profile implements a restricted 2026-07-28 stateless subset. An independent official Go SDK v1.9.0 stdio client passed both the 2025-11-25 and 2026-07-28 read-only profiles in an isolated Linux test. No network listener, general third-party MCP host acceptance or deployed Mesh integration is claimed.

Starting returns admission, not completion; pause returns stopping until the worker has settled. Poll list to inspect state. Starting a paused job resumes verified segmented work or restarts a full stream. Session closure cancels and waits for active jobs, persisting paused, complete or uncertain state. Crash-left running states require local review. Cross-origin redirects are denied for scoped jobs. Same-origin responses remain untrusted; expected checksums are mandatory.

Conservative per-filesystem session admission accounts for each active job's maximum size, assembly and metadata allowance. It is not physical allocation, does not coordinate with other processes, and can reject a resume on a nearly full disk. Use a trusted owner-controlled destination root, protect queue metadata and obtain an independently trusted digest.

## Authenticated HTTPS downloads

For a single exact query-free HTTPS URL, use an owner-owned mode-0600 JSON credential file located in a trusted private directory. The two supported formats are bearer (`url`, `type` = `bearer`, `token`) and Basic (`url`, `type` = `basic`, `username`, `password`). Create the file using a trusted local editor and keep it outside source repositories and shared folders. Never pass actual secrets as command arguments. The URL must match the file's URL exactly; all redirects are refused in credential mode. A trusted expected SHA-256, explicit output and explicit maximum size are mandatory.

```sh
gc-adm get --credential-file ./private-credential.json --out archive.zip --sha256 EXPECTED_SHA256 --max-mib 2048 https://example.org/archive.zip
```

Credentials are held in process memory for the transfer, not enrolled in persistent queues or exposed through API/MCP. The file is plaintext, not a vault. Direct WebDAV file GET may work with Basic or bearer where supported by the server; Read-only WebDAV discovery is implemented and locally fixture-qualified; live provider discovery and uploads are not qualified.

## Checksum-bound mirror failover

```sh
gc-adm mirror --out archive.zip --sha256 EXPECTED_SHA256 --max-mib 2048 --url https://mirror1.example.org/archive.zip --url https://mirror2.example.org/archive.zip --progress
```

Provide two to eight explicitly trusted, distinct query-free HTTPS URLs in preference order and an independently trusted expected SHA-256. Attempts run sequentially, with parallel ranges inside each attempt. Cross-origin redirects are denied. Every mirror has separate recovery state; chunks are never mixed between mirrors. A failed checksum or transfer falls through to the next source, but an existing or possibly published output stops failover. The owner-only OUTPUT.gcmirrors directory retains failed-source state for inspection. Retention across attempts consumes disk space; this is not a global storage reservation. Do not delete active state. Authentication and mirror mode cannot be combined.

## Metalink v4 manifests

Use a local regular XML manifest (maximum 1 MiB) and select one exact file entry. Offline inspection prints a JSON plan without fetching anything. The supported RFC 5854 subset includes file SHA-256, optional exact size and HTTPS mirror priority (lower number first). Only one to eight distinct query-free HTTPS sources are eligible. Other schemes, metaurls, piece hashes and automatic multi-file download are not supported. Manifest names never determine destination paths.

```sh
gc-adm metalink inspect --manifest downloads.meta4 --file archive.iso
gc-adm metalink get --manifest downloads.meta4 --file archive.iso --out archive.iso --sha256 EXPECTED_SHA256 --max-mib 8192 --allow-origin https://mirror.example.org
```

Use an independently trusted digest matching the manifest. Explicitly approve every eligible origin using repeated --allow-origin flags. The engine verifies declared size when present and final SHA-256 before publication; source-specific recovery and HTTPS redirect restrictions remain in force. Manifest inspection can expose source URLs on stdout; keep output private if appropriate.

## Read-only WebDAV discovery

```sh
gc-adm dav list https://example.org/files/
gc-adm dav list --credential-file ./private-credential.json https://example.org/files/
```

The RFC 4918 subset sends one PROPFIND with Depth: 1 and requests resource type, size, last modified and ETag. It returns JSON for direct children with successful resource-type properties, not the collection itself. Credentials must exactly match the query-free collection URL; redirects, cross-origin paths, traversal, ambiguous encoded path separators and deeper descendants are refused. XML is bounded to 1 MiB, 32 levels and 50,000 tokens; DTDs and external entities are not supported. Discovery does not download files or mutate the server. Obtain an independent file checksum and separately authorize an exact file URL for authenticated GET. No live provider qualification, recursive listing, writes, or full WebDAV interoperability is claimed.

## Cooperative cross-process disk budgets

Create an empty owner-only directory on the same filesystem as the output (one shared directory per cooperating owner/filesystem). Use the same directory in direct, queue, mirror, Metalink, FTP and write-enabled API/MCP commands.

```sh
mkdir -m 700 ./download-budget
gc-adm get --budget-dir ./download-budget --max-mib 1024 --out file.iso https://example.org/file.iso
gc-adm queue --state ./private-queue run --jobs 4 --max-mib 1024 --budget-dir ./download-budget
```

The cap must be explicit and at most 64 GiB. Admission checks live leases under an exclusive short-lived directory lock; each active transfer holds an independent kernel lock. Reservations conservatively cover twice the maximum payload plus metadata, and expired leases are reclaimed on the next admission, including after process death. The private budget directory stores only byte counts, not URLs or credentials. Unknown entries or malformed active leases fail closed. Do not share the directory with unrelated applications or remove it while active.

This is a cooperative advisory admission mechanism, not physical allocation or a system-wide filesystem quota. Only processes using the same directory participate; current staged data and active reservations may be conservatively double-counted. Noncooperating writers, quota changes, retained failed mirror data and filesystem exhaustion remain possible. No production budget directory has been installed.

## Native anonymous FTP and explicit FTPS

```sh
gc-adm ftp get --out file.iso --sha256 EXPECTED_SHA256 --max-mib 1024 --progress ftp://example.org/pub/file.iso
gc-adm ftp get --allow-plaintext --out file.iso --sha256 EXPECTED_SHA256 --max-mib 1024 ftp://example.org/pub/file.iso
```

The default requires explicit FTP-over-TLS on the control channel and private TLS on the data channel, with system certificate and hostname validation, TLS 1.2 or later, and no automatic downgrade. Only anonymous binary file retrieval via EPSV is implemented. The data connection uses the existing control peer address, not an arbitrary server-supplied address. Cleartext anonymous FTP requires the explicit --allow-plaintext switch. Both require an independently trusted SHA-256, explicit destination and maximum size. The adapter reuses atomic no-overwrite publication. An interrupted transfer restarts; FTP resume, segmented FTP, implicit FTPS, authenticated FTP accounts, active-mode FTP, directory listing and SFTP are not supported. Local synthetic TLS fixture qualification only.

## Current capabilities

- Concurrent HTTP byte-range workers (1–32 per file) and multi-file jobs (1–16; product capped at 128).
- Retry with bounded exponential delay, configurable or size-selected segment size and HTTP request timeout. HTTP 408, 429 and 5xx retry; other HTTP statuses fail immediately. Range identity violations fail closed.
- Durable priority queue, offline pause/resume/remove, foreground cancellation, live progress, conservative disk admission and optional per-file size cap (including unknown-length streams).
- Shared transfer throttling, batch URL input, explicit output names, JSON result records, Ctrl-C cancellation and local recovery status.
- Strong ETag, exact Content-Range, final URL and byte count validation on segmented transfers; hash-checked persisted chunks.
- SHA-256 output and optional expected digest, owner-only temporary storage, Linux per-target flock, atomic no-clobber hard-link publication and directory sync.
- HTTPS and certificate verification by default; explicit opt-in to HTTP, no HTTPS downgrade, no URL userinfo, no telemetry, no implicit proxy or persistent cookie jar. URL query values are not recorded in recovery metadata; URL hashes and server ETags are local. Use stdin list for sensitive signed URLs rather than shell arguments. Avoid logging sensitive destination paths.
- HTTP/HTTPS for arbitrary directly accessible byte content (archives, ISO, documents, media, software, backups, etc.). It cannot retrieve every website, private resource or unsupported protocol.

## Limitations and security

This is not Stable. Native Linux filesystems with hard-link, flock and directory fsync support are required. Work directories occupy roughly twice final file size during assembly; known-size transfers get conservative per-file free-space admission. It is not an aggregate reservation: competing downloads/processes may still fill the disk. Resuming a nearly full disk can be conservatively refused. Unknown-length streams have no default size cap; specify --max-mib to limit them. Interrupted full-stream transfers restart. A server with a dishonest ETag can provide inconsistent bytes; obtain an independently trusted expected SHA-256 for sensitive downloads. Do not run elevated; destination parent must be trusted. No DRM or access-control bypass. No automatic execution or extraction. HTTPS certificate validation uses system roots. No remote API or network listener; local stdio API/MCP only. Downloads are initiated by the local OS principal; private/internal destinations are intentionally accessible to that principal.

## Planned

1. Active priority reordering, durable scheduling, broader resource reservation and fault injection, adaptive throughput tuning, modern MCP protocol and client interoperability, scoped Mesh integration.
2. Adaptive mirror ranking, scoped credential integration, authenticated FTP/FTPS, resume and SFTP, broader WebDAV interoperability, broader Metalink coverage, BitTorrent/magnet (explicit P2P consent), authorized HLS/DASH media, verified optional adapters.
3. Signed releases, SBOM/provenance, Linux amd64/arm64 installation qualification, packaging and further filesystem/fault-injection tests.
4. MIPS: GoreeCloud UI terminal accessibility and verified design conventions; Mesh scoped integration; Identity authorization before any remote API; GoreeShield privacy controls and Wardveil verified security scanning hooks. No integration is claimed until tested.

See SECURITY.md for threat boundaries. Report issues without private URLs or credentials.

Project records: [changelogs](docs/CHANGELOGS.md), [implemented features](docs/IMPLEMENTED%20FEATURES.md), [planned features](docs/PLANNED%20FEATURES.md), [roadmap](docs/ROADMAP.md), [competitive objectives](docs/COMPETITIVE-OBJECTIVES.md), and [integrations](docs/INTEGRATIONS.md).

## Android ARM64 hardware qualification

An Android-targeted CLI binary (not an APK) was compiled with Go 1.27.4, GOOS=android, GOARCH=arm64 and CGO_ENABLED=0. On the owner-authorized OnePlus Nord N200 (DE2117), Android 17, non-root ADB shell, the 0.6.0-dev baseline passed 37 of 53 top-level test entries. Android denied hard-link publication. The 0.6.1-dev patch retains the existing hard-link path and falls back on Android ARM64 to kernel renameat2(RENAME_NOREPLACE) for unsupported or denied hard links. There is no ordinary replacement-rename fallback. Both source and destination directories are synced before recovery cleanup after a move; a durability error reports possible publication, not successful completion. The fixed code passed 55 top-level test entries on physical hardware (including subprocess helper), and Linux AMD64 race detection. No APK, persistent phone installation, app sandbox, shared-storage, or native Linux ARM64 hardware acceptance is claimed.

## Modern MCP read-only qualification

`gc-adm mcp --modern-readonly --state ./private-queue --root ./downloads --allow-id 1` selects the restricted 2026-07-28 stdio profile; it is incompatible with --allow-start. Supports server/discover, tools/list and adm_list through tools/call. The removed modern ping method is rejected (legacy ping remains supported). Optional standardized logLevel metadata is validated but ignored; no logging notifications are enabled. Every request independently validates protocol-version and client-capabilities metadata, with optional bounded clientInfo; replies use complete result envelopes and serverInfo metadata. Client metadata never chooses scope. Unsupported protocol versions receive a bounded version error. No subscriptions, extensions, multi-round-trip input, write tools, pagination, HTTP or SDK conformance claim. The legacy handshake profile remains default. See the [official specification](https://modelcontextprotocol.io/specification/2026-07-28/basic).

Strict JSON input validation rejects duplicate keys including escaped and case-fold-equivalent forms at any depth, invalid UTF-8, trailing values, frames over 64 KiB and excessive nesting/tokens. Legacy MCP params._meta is bounded to 4 KiB, checked for a valid progress token if present, and discarded rather than logged, forwarded or used for authorization. Modern reserved metadata is not interpreted as legacy authorization.

## Independent SDK acceptance

December 3, 2026: protected 0.6.3-dev source 33459e5 (PR #3), identical to candidate 186129b, passed official Go MCP SDK v1.9.0 in both legacy 2025-11-25 and modern 2026-07-28 read-only sessions. A network-disabled Bubblewrap fixture used the verified Linux AMD64 binary, exact protocol negotiation, list/call, explicit denied start, read after denial, approved-only redacted results, byte-identical queue and no output files. The separate [qualification module](qualification/mcp-sdk/README.md) is not a runtime dependency. Full conformance, write-enabled SDK sessions, live Mesh and production authentication remain unqualified. All 60 Linux race-tested and 60 physical Android regression entries passed for the underlying native candidate; required PR and post-merge CI passed.

The independent SDK fixture also passed legacy 2025-11-25 write-enabled local stdio against a disposable sandbox TLS server: deny-before-I/O, concurrency admission, pause/restart, SHA-256 publication, bad-digest refusal, no-clobber and persisted queue outcomes. Modern MCP remains read-only. No native runtime changes or production services involved.

## Development release packages

See [offline package and signature qualification](qualification/release/README.md). Reproducible native Linux AMD64/ARM64 and Android ARM64 CLI archives, exact-source archive and canonical signed manifest are now supported by a separate development packaging tool. Local disposable signature/negative tests passed; no production signer, default installation, APK or Stable release. Mesh PR #131 also passed actual-source read-only development qualification (Mesh 510488a; CLI-ADM 6221190), not production MIPS.

Private signed development installation tooling and proposed owner signing lifecycle: see [installation qualification](qualification/release/INSTALL.md). Isolated Linux AMD64 installation, explicit source-pinned upgrade/rollback, retired-signer denial and deactivation passed. No production signing identity or default install.

Native Linux ARM64 qualification is now defined in the hosted CI workflow using ubuntu-24.04-arm, architecture assertions, race regression, reproducible native executable and the complete signed-package installation/rollback fixture. Check the exact run before claiming qualification. This is not production signing, a user-device install or Stable.

Representative live HTTPS qualification passed on Linux AMD64: public owner GitHub object and official Go 34192889-byte source archive, four range workers, forced interruption, intact chunk reuse, deliberately corrupted chunk repair, publisher SHA-256, no-clobber and recovery cleanup. See [live HTTPS qualification](qualification/live-https/README.md). Native Linux ARM64 hosted qualification passed PR #8 and post-merge CI (60 race-test entries and signed private install fixture). Both Linux checks required. No runtime change or Stable claim.

Representative public HTTPS mirror and local Metalink v4 live transfers passed December 4: wrong-checksum failover with isolated source state, priority sorting, unapproved origin/independent digest refusal, wrong-size failover to approved second origin, publisher SHA-256 and no-clobber. See qualification/live-https/. Authenticated HTTPS, WebDAV and FTPS live-provider qualification remain open.

Representative live authenticated HTTPS (Basic/Bearer public fictional test values) and anonymous explicit FTPS (NASA SPDF public file, independent HTTPS byte comparison and SHA-256, no-clobber) passed December 4. See qualification/live-https/. Live WebDAV and plaintext FTP remain fixture-only. No production credential, signing or Stable claim.

December 4 security hardening: bounded budget directory enumeration and record reads; invalid UTF-8 FTP paths/control commands and DAV paths refused; ambiguous duplicate DAV status/collection declarations rejected. Independent read-only rclone WebDAV HTTPS fixture passed in network isolation with fictional credentials. Production OpenCloud interoperability remains unverified.

### Strict single-artifact transfer (development)

`get --strict-size BYTES --sha256 SHA256 --out FILE HTTPS_URL` requires one HTTPS URL, explicit positive exact byte size and independently trusted SHA-256. It refuses redirects (including same-origin redirects) and limits bytes to the exact expected size. Existing strong-validator segmented recovery and final digest/no-overwrite checks apply. Servers without a usable range validator may use a bounded full transfer; interrupted streaming is not segmented resume. This option does not authenticate a publisher or authorize installation; App Explorer performs its own catalog and APK identity checks. Existing non-strict CLI behavior is unchanged.
