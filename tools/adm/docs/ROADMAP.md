# Roadmap

- Phase 1: native HTTP(S), safe ranges and resume — initial development implementation on main f7ba3fa.
- Phase 2: durable queue, progress, bounded resources and safe recovery — merged PR #2 on protected main 3ec3179, hosted CI passed.
- Phase 3: scoped local API/MCP, active pause/resume and session-local disk admission — isolated 0.3.0-dev candidate, 26 local tests. Mesh and client interoperability open; opt-in cross-process admission implemented in 0.6.0-dev.
- Phase 4: authenticated HTTPS and ordered checksum-bound mirror failover — 0.4.0-dev local candidate; additional protocols, real-service qualification and P2P/media remain open.
- Phase 5: release qualification — independent protocol/failure tests, hardware and filesystem acceptance, signed artifacts, secure installation and rollback, governing documentation and MIPS acceptance.

No official Stable version exists. Do not imply parity with established download managers before comparative qualification. Track current issues and PRs in GitHub; task obligations in Vikunja.

Phase 4 update: 0.5.0-dev local candidate adds bounded Metalink v4 and WebDAV discovery. SFTP, authenticated/resumable FTP/FTPS, media/P2P and broader live interoperability remain open.

0.6.0-dev local candidate: cooperative cross-process resource admission and anonymous FTP/explicit FTPS implemented. No published release or live provider acceptance.

0.6.1-dev: physical Android ARM64 CLI qualification and no-overwrite publication fix. Protected main and Stable remain unchanged.

0.6.2-dev: local strict JSON hardening and restricted stateless read-only MCP 2026-07-28 profile; 59 Linux test entries passed. Official SDK, source-pinned Mesh and hosted CI qualification pending.

0.6.2-dev physical Android regression 59/59 confirmed; 0.6.3-dev modern wire correction candidate. Source-owned Mesh adapter and official SDK interoperability remain open.

0.6.3-dev protected main 33459e5: PR #3 and post-merge CI passed, 60 Linux and physical Android entries passed. Independent official Go SDK v1.9.0 read-only stdio passed both selected versions in a network-disabled Linux sandbox. Test fixture pinned in separate module; write-enabled SDK, source-owned Mesh, MIPS, real providers and signed distribution remain open.

December 3: official SDK legacy write acceptance passed disposable loopback TLS, scope, admission, pause/restart, checksum and persisted-state gates; both read-only revisions re-passed. Remaining P0: source-owned Mesh/MIPS, release signing and distribution. No native runtime changes.

December 3: Mesh #131 at 510488a passed exact-head/post-merge CI against CLI-ADM 6221190 and now has required cli-adm-go-contract check; local synthetic permission gates do not confer production MIPS. Development packaging and detached signature verification passed reproducibility and disposable signing negatives. Production signer lifecycle, installation, real-provider/native ARM64 and Stable gates remain.

December 3: private signed development installer and signer overlap/withdrawal fixture passed against two protected source snapshots of 0.6.3-dev. Production signing and installation approval, real provider/native ARM64, MIPS and Stable remain open.

December 3: add native Linux ARM64 hosted qualification, preserving AMD64 CI and previous source-pinned rollback fixture. Verify both exact-head jobs and post-merge evidence; then make the new native job required. No Stable claim.

December 3: PR #8 merged at eacec2f; exact-head CI 47228887168 and post-merge CI 47229236589 passed native AMD64 and ARM64. Both native checks mandatory. Public owner HTTPS and official Go archive real segmented crash recovery with deliberate corruption repair passed, see qualification/live-https/. Broader providers, production signing/default installation, Mesh/MIPS and Stable remain open.

December 4: PR #9 merged as 2906b78 after both mandatory exact-head native Linux checks passed; no native runtime changes. Representative live ordered mirror and local Metalink v4 failover passed. Remaining live authenticated HTTPS/WebDAV/FTPS, production signing/default install and MIPS/Stable.

December 4: PR #10 merged bfeb9f0 and both required post-merge checks passed. Live public Basic/Bearer HTTPS and anonymous explicit FTPS passed. Current first-Stable decision BLOCKED: live WebDAV and remaining declared provider coverage, owner-managed signer/trust, production packaging/default installation, security/privacy and applicable MIPS evidence. Exact scope and acceptance register must be finalized; no new feature expansion.

December 4: PR #11 merged a4d5644, both required PR checks passed. Stabilization candidate bounds budget enumeration/records, rejects invalid FTP/DAV encoding and ambiguous DAV properties; local 63-entry race suite and independent isolated WebDAV server test passed. Exact hosted/physical qualification pending. Stable remains blocked on final security/privacy, owner trust, applicable MIPS, external WebDAV and final signed install.
