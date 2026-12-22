# ZIP metadata preflight

Revision: 2 · Last edited: 2026-12-09T18:30Z

Run `ucli file zip-audit ARCHIVE.zip` on an explicitly chosen regular local file. This command reads at most 8 MiB, never opens ZIP members, does not extract anything, and doesn't report archive paths or member names. It uses the Python standard library. `0` means the central-directory metadata passed the checks below; `1` means findings or invalid/unavailable input. Findings produce JSON on stdout; invalid input produces a generic error on stderr. The result is an offline advisory, not a security verdict.

The schema-1 report contains fixed finding codes, entry counts and declared byte totals. Policy: at most 2,048 entries, 16 path components, 32 MiB declared data per member, 128 MiB declared total and a 200:1 declared expansion ratio. The preflight flags absolute, traversal, nonportable and conflicting names, links/special file metadata, encrypted entries, methods other than stored/deflated, and inconsistent declared sizes. Name collision checks use conservative Unicode normalization; some archives usable on a single platform may be refused. An excessive entry count omits partial totals. No outer archive metadata, members, comments or caller paths are emitted.

The central directory can be untrustworthy. This command does not check member payloads, CRCs, local headers, archive signatures or malware. `payload_verified` and `extraction_authorized` are always false. Keep your extractor's path, symlink, size and content checks enabled regardless of this result. Use a quiescent source. Links and Windows reparse points are refused; reads check file identity and size on open and descriptor metadata before and after inspection. Hosted, arbitrary-path and unattended execution are not supported.

## Mesh qualification boundary

Registry ID: `ucli.file.zip-audit`, local-read. [Mesh #161](https://github.com/GoreeCloud/mesh/pull/161)
qualified only the fixed synthetic adapter in development. The protected merge
`60c1127b95e2ff040f93d5b62f0378acbdd119f1` pins UCLI source
`f7523b24dec7e45ab67b29b3a9091f2a2bbe7d1e` and package tree
`8fdbcdb16cdcfcd3481f11b6f4bdef84c2a373cc`.
[Hosted CI](https://github.com/GoreeCloud/mesh/actions/runs/48062255914) ran
the real nonroot CLI on two generated ZIPs. The fixture projects only outcome
and observation time; its outer MCP envelope identifies the synthetic fixture.
A caller cannot supply a path, archive, URL, extraction request or command.
No raw receipt, archive descriptors, names or sizes cross the boundary.

Fixture gates are not live policy enforcement. The registry reports
`development-qualified` with scope `synthetic-status-only`, while
`production_authorized` and `remote_execution_allowed` remain false.
No live Mesh transport, Identity enrollment, policy grant, payload inspection or
production execution is qualified.
