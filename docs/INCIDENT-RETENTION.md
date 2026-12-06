# Private incident receipt retention (development)

Linux-only, owner-local explicit write. Reuses the existing incident schema
and lifecycle checks. This is not automatic incident capture or evidence of
an actual remediation. Do not supply secrets, raw logs or family data.
Use an existing owner-only 0700 local directory with trusted, quiescent
parents, and a single-link owner-only 0600 regular JSON source (64 KiB max).
Paths may be visible in shell history and argv; use non-sensitive names.

    python3 -B -m ucli incident retain PRIVATE_SOURCE.json PRIVATE_RECEIPT.json
    python3 -B -m ucli incident retain PRIVATE_SOURCE.json PRIVATE_RECEIPT.json --apply

Preview reads and validates but creates nothing. It is not a revision-bound
approval token; apply re-reads and validates the supplied source. Apply
writes only the validated bytes to a new owner-only temporary file, flushes
and fsyncs it, atomically publishes with a same-directory no-replace hard
link, removes the temporary name, fsyncs the directory, and checks exact
readback and permissions. Source is not modified. Existing destinations,
including symlinks, are not overwritten. Missing directories are not created.
Use local Linux filesystems supporting hard links and directory fsync;
shared, hostile, network, or concurrently modified paths are not qualified.

JSON result has schema_version, ok and status only. Exit 0: preview or
retained. Exit 1: destination-exists, refused, unsupported-platform or
publication-uncertain or staging-uncertain. If the process dies or the write outcome is uncertain,
do not retry blindly. Inspect the destination with incident validate and
compare privately to the intended source; preserve the existing final file
and investigate any .ucli-incident-* staging files before authorized cleanup.
A crash can leave a private staging file; no general power-loss or filesystem
durability guarantee is asserted. No automatic deletion or rollback. No
authenticity, secret scanning, tamper protection or external attestation.

Registry: ucli.incident.retain, explicit-write, linux-only, Mesh
required-unqualified. No remote execution or production authorization.
The existing synthetic validation-only adapter does not grant write access.
Future Mesh write qualification requires a distinct scoped approval-bound
operation, private data handling, replay/collision/uncertain-write recovery,
and deny-first tests. Retention remains local and opt-in until accepted.

## Verified process-interruption recovery rehearsal

Linux synthetic tests kill the child process after four real filesystem
operations: temporary file fsync, final hard-link publication, temporary
name unlink, and directory fsync. The parent observes SIGKILL, independently
checks exact bytes, file type, ownership, permissions, link count and
incident schema, and verifies that an existing final name cannot be replaced.

| Observed state after interruption | Safe operator handling |
| --- | --- |
| Final absent; one private staging file | Verify operation stopped, source and stage match, stage is single-link and owner-only; preserve evidence, then only explicitly authorized cleanup/retry. |
| Final present; staging alias is same inode | Verify exact source/final bytes, permissions, both names and link count; preserve final. Only explicitly authorized removal of that exact staging alias, then directory fsync and recheck. |
| Final present; no staging alias | Compare source and final privately, validate record, verify owner/mode/link count; retain the existing final, do not retry. Sync directory where applicable. |
| Missing, mismatched, unexpected or uncertain evidence | Stop and investigate; no automatic cleanup, repair or retry. |

Do not infer publication from a lost CLI receipt. A valid record alone does
not establish that it matches the intended source. These are process-kill
tests on a disposable local filesystem, not abrupt host/power-loss, malicious
concurrency, remote filesystem or backup-recovery qualification. No recovery
command automatically removes a staging file.

A staging-uncertain result means cleanup failed before confirmed final publication; a private staging name may remain, and an existing destination may belong to another operation. Publication-uncertain includes directory-close errors after otherwise successful publication. Preserve all evidence and reconcile privately; neither status permits blind retry or automatic deletion.
