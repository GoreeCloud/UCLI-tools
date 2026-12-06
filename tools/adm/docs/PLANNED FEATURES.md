# Planned features

These are unimplemented or incomplete, not release promises.

| Priority | Capability | Acceptance |
| --- | --- | --- |
| P0 | Mesh and MCP interoperability | Official Go SDK v1.9.0 read-only stdio passed for both protocol revisions; legacy write-enabled SDK acceptance also passed; qualify other clients, source-pinned Mesh and production identity. Modern writes not enabled. |
| P0 | Resource and recovery hardening | Cooperative cross-process admission and abrupt-kill lease recovery implemented locally; qualify low-disk fault injection, durable receipts and physical/quota-aware admission. |
| P1 | Active scheduling | Per-job pause/resume is implemented in scoped candidate; add active reorder, scheduled starts and bounded retry policies; no lost or duplicated jobs after restart. |
| P1 | Authenticated HTTPS and mirrors | Local exact-URL Basic/bearer and ordered checksum-bound failover implemented; qualify real services, vault and adaptive ranking. |
| P1 | Protocol adapters | Native anonymous FTP/explicit FTPS, restricted WebDAV and Metalink implemented locally; SFTP, authenticated/resumable FTP and real-provider qualification remain. |
| P2 | P2P and authorized media | Explicit consent for BitTorrent/magnet; licensed/authorized HLS/DASH with bounded manifests, no access-control bypass. |
| P2 | Distribution | Signed builds, SBOM and provenance, verified native hardware and install/rollback. |

Metalink and WebDAV restricted subsets now exist locally. Remaining: real provider acceptance, broader manifest features and protocols, recursive discovery only if authorized, and broader quota-aware disk admission.

0.6.0-dev implements opt-in cooperative cross-process disk admission and anonymous FTP/explicit FTPS locally. Remaining: physical or quota-aware reservation, live-provider qualification, authenticated FTP, FTP resume and SFTP.

Android ARM64 non-root CLI qualification passed in an isolated ADB shell. Remaining: app sandbox and storage integration if Android app packaging is requested, and native Linux ARM64 qualification.

Remaining release gates: owner-managed production signing identity with independent trust, provenance/notice and SBOM review, installation/removal and rollback, real-provider/native Linux ARM64 qualification and applicable MIPS. The development package and signature fixtures are implemented; no production trust established.

Private signed installation and disposable key rotation/rollback fixture passed. Remaining: actual owner identity and trust distribution/recovery, default installation acceptance, native ARM64, power-loss recovery, production Mesh/MIPS and Stable gates.

Native Linux ARM64 hosted acceptance is now explicitly exercised by linux-arm64 CI; keep hardware runtime status pending until the exact run passes. User-device acceptance, live providers, production signing and MIPS remain separate.

Native hosted Linux ARM64 qualification and representative live HTTPS segmented recovery passed. Broader authenticated/live protocol-provider acceptance, real Mesh/MIPS, owner signing and default install remain open.

Remaining live protocol acceptance: authorized authenticated HTTPS, WebDAV and anonymous/explicit FTPS providers. Public HTTPS segmented recovery and representative mirror/Metalink failover passed.

Remaining live provider acceptance: scoped WebDAV, plaintext anonymous FTP if retained in first Stable scope; real credential management and applicable MIPS. Live public Basic/Bearer HTTPS and explicit FTPS now passed.

Independent WebDAV server interoperability passed in isolation; live OpenCloud and remaining applicable production gates remain open. No new feature expansion.
