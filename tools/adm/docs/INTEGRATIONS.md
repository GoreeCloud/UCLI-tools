# Integrations

The native Go engine uses the standard library, Linux filesystem primitives and HTTP(S). No external Go modules, server daemon or external download manager are required for the native executable. The separate SDK qualification module is development-only. GitHub Actions uses a pinned checkout action; hosted CI is evidence for the exact candidate only.

| Integration | Qualification and boundary |
| --- | --- |
| GoreeCloud UI | Plain text terminal interface with no color dependency; centralized terminal design qualification pending. |
| GoreeCloud Mesh | Owner-local JSON-RPC API, legacy MCP and opt-in stateless 2026-07-28 read-only MCP subsets tested locally. Official Go SDK v1.9.0 read-only stdio accepted both 2025-11-25 and 2026-07-28; source-owned Mesh development contract passed; production host and real MIPS acceptance pending. |
| GoreeCloud Identity | Local OS principal plus launch-approved exact queue IDs and root control current candidate; Identity authorization required before remote access, not implemented. |
| GoreeShield | Private state directory, redacted queue listing, no telemetry, no URL queries in persistent queues; encryption/retention integration pending. |
| Wardveil | Transport/identity/checksum controls and recovery safeguards; no live malware scanner or Wardveil policy integration claimed. |
| OpenCloud | Retained files and operational documentation remain governed by OpenCloud; no automatic upload or synchronization from CLI-ADM. |
| Third-party sources | Public HTTPS, segmented recovery and representative mirror/Metalink live cases passed; Basic/bearer HTTPS and anonymous explicit FTPS also passed representative live tests; WebDAV and plaintext FTP remain fixture-qualified; broader live service and vault integration pending. No DRM/access-control bypass. |

Keep credentials out of source, documentation, logs and queue metadata. Do not expose the downloader to untrusted remote callers.

Protocol references: [RFC 5854 Metalink v4](https://www.rfc-editor.org/rfc/rfc5854), [RFC 4918 WebDAV](https://www.rfc-editor.org/rfc/rfc4918). Restricted subsets locally tested against synthetic fixtures; no production provider integration claimed.

Native anonymous FTP and explicit FTPS (RFC 4217 TLS protection and RFC 2428 EPSV) implemented and locally fixture-tested; other FTP modes and SFTP remain open. Cooperative disk budget uses Linux flock/statfs, not a remote service or physical quota.

Android-specific ARM64 CLI execution: verified on physical Android 17 in a non-root ADB shell, using standard Go and Linux kernel no-replace rename fallback. This is not an Android app or an installed service.

Modern protocol reference: [2026-07-28 base](https://modelcontextprotocol.io/specification/2026-07-28/basic), [discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) and [version negotiation](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning). Restricted owner-local profile only; no production integration or Identity assurance.

Source review: Mesh synthetic stateless dispatcher is restricted to mesh__*__status_read synthetic names and canonical fictional status results. Do not feed real CLI queue rows into that synthetic bridge; a separate owner-approved, pinned adapter and privacy projection are required. The July 2026 base specification defines logLevel as optional; CLI-ADM validates its enumeration without logging, and rejects removed modern ping. Legacy ping remains available.

Independent SDK evidence: [qualification fixture](../qualification/mcp-sdk/README.md), upstream v1.9.0 commit a6e937f87440453759a4f21604ee9640372d350d, CLI executable from protected source 33459e5. Linux AMD64 sandbox with no network/home, exact negotiated versions, explicit denial plus follow-up read and unchanged queue. All 12 downloaded modules checksum-verified; OSV found GO-2026-5024 only in x/sys v0.41.0 Windows package, absent from Linux imports. This does not authorize Windows deployment or dependency redistribution; SDK license transition and notices remain separate. No SDK code bundled with CLI-ADM.

Independent legacy SDK write qualification: actual 0.6.3-dev binary under network-isolated Bubblewrap; per-child disposable TLS trust, exact enrolled IDs and trusted digest, explicit cap, one active job. Denial before network, pause/restart, good/bad checksums, no overwrite and durable state verified. No production remote authorization or Mesh deployment.

Mesh development milestone: [Mesh PR #131](https://github.com/GoreeCloud/mesh/pull/131), main 510488adaac6a7aa952ebfc89408bc5d7f2d53b7, pinned actual CLI-ADM 6221190, native API and modern MCP read-only disposable queue, four local gates and minimal state/time projection. All hosted checks passed; new required source-contract check. No production data/Identity/GoreeShield/Wardveil authorization. Separate release packager uses trusted local Git/Go/Python/OpenSSH only, not native runtime dependencies.

Private installation tooling uses existing Go development package, Python standard library, Linux filesystem/lock and OpenSSH signature verifier. No runtime dependencies or remote integration. Proposed owner signing trust lifecycle documented, not provisioned.

Native hosted ARM64 qualification uses GitHub standard ubuntu-24.04-arm, pinned existing checkout, read-only permissions, no retained checkout credentials, no downloaded Go modules or production signing credentials. Native ARM64 execution and private installation fixture; no host deployment.

Representative external HTTPS acceptance: GitHub raw public owner object and official Go public source archive, exact publisher SHA-256, actual four-range segmented crash recovery and corruption repair. No credentials, external writes or production queue. Other live protocols and production Mesh/MIPS unqualified. Native hosted Linux ARM64 CI passed.

Live public-provider evidence now includes actual HTTPS mirror checksum failover and local Metalink cross-origin exact-size/digest failover, with explicit approval and isolated state. Remote manifest provider, WebDAV and plaintext FTP remain unqualified live; Basic/Bearer HTTPS and anonymous explicit FTPS passed representative live cases. No live production MIPS.

Live public Basic/Bearer HTTPS and anonymous explicit FTPS representative cases passed; production credentials, vault, WebDAV and plaintext FTP live acceptance remain open. No MIPS production authorization or Stable claim.

Independent WebDAV server qualification uses existing rclone 1.76.0 only in isolated test environment; not a dependency, production endpoint or imported code. Read-only HTTPS Basic and exact direct-child scope/file GET verified.
