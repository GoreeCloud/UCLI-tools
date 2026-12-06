# Changelogs

## 0.6.3-dev — modern MCP wire corrections, protected development preview

- Extended independent Go SDK v1.9.0 qualification to the legacy write-enabled stdio profile using isolated TLS loopback; pause/restart, checksum, scope, no-overwrite and durable outcomes passed. No native runtime changes.

- December 3: protected PR #3 merged as 33459e5; candidate and merged source trees match, required PR and post-merge CI passed.
- Independent official Go SDK v1.9.0 read-only stdio acceptance passed for protocol revisions 2025-11-25 and 2026-07-28, including explicit denied start, subsequent read, private-field exclusion and byte-identical queue. Retained independent nested qualification module; no native runtime dependency or new executable release.

- Reject the removed modern ping method and accept bounded standardized logLevel values without enabling logging. Legacy ping remains available.
- 0.6.2-dev passed all 59 physical Android ARM64 ADB-shell regression entries; temporary phone files removed.
- Source-based review of Mesh synthetic dispatcher found it restricted to fictional status projections, not real CLI queue data; a separate source-owned adapter remains required.

## 0.6.2-dev — MCP hardening, local candidate

- Reject duplicate JSON names and folded aliases at any depth, and bound JSON bytes, nesting and tokens.
- Accept bounded legacy MCP request metadata without authorization effects.
- Opt-in restricted stateless MCP 2026-07-28 read-only discovery/list/call profile; reject write-enabled launch and unsupported versions.
- Four new top-level regression tests (59 entries including subprocess helper). Local qualification only; no external SDK or live Mesh acceptance.

## 0.6.1-dev — Android compatibility patch, local candidate

- Physical OnePlus Nord N200, Android 17 ARM64 non-root ADB qualification identified 16 failing baseline test entries caused by denied hard-link publication.
- Added Android ARM64 atomic no-overwrite renameat2 fallback, source-directory durability sync and two publication collision tests.
- Fixed implementation passed 55 top-level tests on the actual phone and Linux AMD64 race testing. No release or persistent phone installation.

## 0.6.0-dev — local candidate

- Added opt-in cross-process cooperative disk-budget leases, crash reclamation and shared CLI/queue/API admission.
- Added native anonymous FTP and explicit FTPS with TLS control/data, passive peer pinning, bounded transfers and atomic checksum publication.
- Local 53 top-level test entries (including subprocess helper), static analysis and native builds. Not published or released.

## 0.5.0-dev — local candidate

- Added restricted Metalink v4 inspection and checksum-bound, approved-origin download with ordered mirror failover and declared-size enforcement.
- Added read-only authenticated WebDAV Depth: 1 discovery and bounded XML validation.
- Nine additional top-level regression cases (41 total). Local Linux AMD64 execution and ARM64 cross-build passed. Not published or released.

## 0.4.0-dev — local candidate

- Added exact-URL authenticated HTTPS with owner-only JSON credential file, Basic/bearer support, strict redirect refusal, checksum and size requirements.
- Added explicit ordered HTTPS mirror failover, mandatory expected checksum and independent source recovery directories.
- Six new regression tests (32 top-level cases total); Basic and bearer exercised separately. Local candidate, no hosted CI or release.

## 0.3.0-dev — local candidate

- Added bounded owner-local JSON-RPC API and handshake-era MCP subset for approved queue jobs.
- Added active scoped pause/resume, strict destination and job authorization, mandatory write checksum and size cap, same-origin redirect policy and session-level disk admission.
- Added seven synthetic regression tests (26 total). Not published or released; client and Mesh qualification pending.

## 0.2.0-dev — 2026-12-02 (US local date)

Development candidate in PR #2, not a release.
- Added owner-local durable priority queue with foreground concurrent execution and offline pause, resume and remove.
- Added progress, recent transfer rate, estimated completion, size-based segment selection, per-file size caps and conservative disk admission.
- Classified HTTP failures; reject changed range identities without retry.
- Added a recovery marker and exact legacy segmented-state migration; refuse unknown entries, replace recursive cleanup with nonrecursive cleanup.
- Added ten regression tests (19 total); Linux AMD64 and ARM64 cross-builds and race detector passed locally. See PR for exact hosted checks.
- Queue persistence is plaintext owner-only metadata; query-bearing URLs are not accepted. Unmarked older nonempty stream recovery must be inspected manually.

## 0.1.0-dev — 2026-12-02 (US local date)

Initial public development source f7ba3fa; native HTTP(S) segmented downloads, hash-checked resume, batch, rate limit, checksums and no-clobber publication. Nine local tests and hosted CI run 47030290634 passed. No Stable release.

December 3 release tooling: separate reproducible development packager and detached SSH signature verifier, with disposable negative tests and native CI qualification. Mesh PR #131 source-owned read-only development contract passed and merged; no native runtime changes, production signing or Stable claim.

December 3: development-only private Linux installer and signed rollback/rotation fixture passed against protected source 4e57ace and prior 6221190, both 0.6.3-dev; required CI extended. No native runtime, real signing authority or default install change.

December 3: added native hosted Linux ARM64 qualification job (architecture assertions, race suite, native execution and reproducibility, disposable signed install/rollback). Hosted acceptance must be verified; native runtime unchanged.

December 3: confirmed PR #8 native Linux ARM64 60-entry race suite, reproducible execution and signed private installation/rollback fixture, exact-head and post-merge CI passed. Representative live HTTPS owner object and official Go source archive segmented crash recovery/corruption repair passed. Documentation only; native runtime unchanged.

December 4: live ordered HTTPS mirror and local Metalink v4 approved-origin failover qualification passed. Documentation only; native runtime unchanged.

December 4: live anonymous explicit FTPS and public Basic/Bearer HTTPS interoperability passed; no native code change. PR #10 merged bfeb9f0; post-merge CI 47337030629 passed.

December 4 stabilization: bounded budget enumeration, bounded lease reads, invalid UTF-8 FTP/DAV rejection and ambiguous DAV XML rejection; added three native regression entries. Independent rclone HTTPS WebDAV fixture passed. Runtime changed; requalify exact source before release.
