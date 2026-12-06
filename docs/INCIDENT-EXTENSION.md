# Private incident follow-up snapshots (development)

Linux-only owner-local explicit operation. Append exactly one sanitized
diagnosis, remediation, validation or resolution event to a validated
predecessor, creating a separate new record. Never modify the predecessor
or event input. Reuses incident.check and the private retention publisher.

    python3 -B -m ucli incident extend PRIOR.json EVENT.json NEXT.json
    python3 -B -m ucli incident extend PRIOR.json EVENT.json NEXT.json --apply

Use existing trusted quiescent owner-only 0700 directories, single-link
owner-only 0600 regular JSON inputs, each <=64 KiB. EVENT.json is a single
event object matching INCIDENT-LIFECYCLE.md, not an array or command.
Do not include raw logs, credentials or private family data. The command
does not perform diagnosis, execute fixes, or verify the truth of evidence.
Preview validates both inputs and the complete resulting lifecycle, checks
the size limit and destination availability, without writing. Apply
re-reads and validates; preview is not a revision-bound approval token.
The new record preserves all prior metadata and events semantically and
adds one event. Its JSON representation may differ from the predecessor.
No overwrite, including input paths. The publisher verifies exact new
bytes, permissions and no-replace publication. Existing originals remain.

Closed or blocked terminal records cannot be extended; create a separately
authorized linked incident for new work. A fix cannot be recorded as
verified until prior diagnosis, remediation and passing validation meet
the existing schema. Timestamps must be chronological. Enforce the 64
event and 64 KiB output bounds. Exit 0 for preview/retained, exit 1 for
refused/destination-exists/publication-uncertain/staging-uncertain/unsupported-platform.
If interrupted or uncertain, preserve the destination and inspect
privately against the intended predecessor and event before retry.
See INCIDENT-RETENTION.md for recovery. There is no automatic cleanup.

This is non-overwriting snapshot creation, not immutable storage, a
cryptographic chain, authenticated audit trail, concurrency-safe head
selection or prevention of forks. Operators must select the latest
verified predecessor and preserve it. No hidden event collection or
secret scanner. Registry ucli.incident.extend, explicit-write,
linux-only, required-unqualified. Mesh validator grants cannot
authorize writes; separate approval/recovery qualification required.

A staging-uncertain result means cleanup failed before confirmed final publication; a private staging name may remain, and an existing destination may belong to another operation. Publication-uncertain includes directory-close errors after otherwise successful publication. Preserve all evidence and reconcile privately; neither status permits blind retry or automatic deletion.
