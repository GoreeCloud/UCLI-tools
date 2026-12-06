# Competitive objectives

Comparison targets for future measured evaluation: aria2 (multi-protocol CLI), curl and wget (HTTP/file transfer workflows), and established graphical download managers (queue and recovery experience). These are benchmark targets, not imported dependencies or a claim of parity.

| Objective | Qualification criterion |
| --- | --- |
| Native transfer performance | Reproducible synthetic and authorized public-origin benchmarks with single/parallel connections, bounded resources and exact checksums. |
| Reliable recovery | Interrupted transfer and abrupt-kill tests with no false completion and no overwriting. |
| Protocol coverage | Document supported authentication and integrity behavior for each protocol, test independently. |
| Automation | Stable CLI and scoped API/MCP contracts, deterministic exit codes and machine-readable results. |
| Privacy | No telemetry by default, minimized local metadata, owner-controlled state and no credential leakage. |
| Usability | Accessible non-color-dependent CLI, progress, queue and documented failure recovery. |

Current gap: no published comparative throughput measurements, multi-protocol parity, remote integration or Stable release. Local scoped legacy and restricted modern read-only MCP qualification is not evidence of third-party client interoperability.

Independent read-only official Go SDK interoperability is now measured for two MCP revisions, not evidence of full protocol conformance or competitor parity.

Legacy SDK controlled-write fixture adds measured local transfer lifecycle acceptance; remote service integration and competitor benchmarking remain unqualified.

Reproducible development package and scoped manifest-signature fixture provide measured local distribution integrity evidence; no production update ecosystem, signed Stable release or competitor parity claim.

Measured private development activation, rollback, signer withdrawal and deactivation fixture; no production installer, automatic update or competitor parity claim.

Native ARM64 CI provides a separate measured runtime qualification gate, not an emulator-only build or a platform-parity claim.

Measured representative live segmented interruption/recovery and corruption repair, with publisher integrity and no-clobber. Rate-limited test is not a throughput comparison. No competitor parity claim.

Representative public mirror and Metalink failover now measured against independent checksums, origin scope and size enforcement; no throughput or competitor parity claim.

Measured representative external HTTPS authentication and anonymous explicit FTPS acceptance; no broad provider, throughput or competitor parity claim.

Measured independent WebDAV server interoperability and bounded malformed-input refusal; no broad provider parity claim.
