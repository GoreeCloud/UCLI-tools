# Opt-in incident observation (development)

Linux-only, owner-local, explicit operation. This is a bounded first step
toward automatic failure recording; not an arbitrary command runner,
shell hook, automatic monitor, subprocess wrapper, or background service.
Only three fixed in-process read-only UCLI checks are supported:
ucli.file.hash, ucli.text.count and ucli.text.json-check. Their existing
regular-file and byte limits apply. Trusted, quiescent local paths only.

    python3 -B -m ucli incident observe PRIVATE_DIR ucli.text.json-check INPUT
    python3 -B -m ucli incident observe PRIVATE_DIR ucli.text.json-check INPUT --apply

Existing owner-only 0700 directory required. Preview checks eligibility and
directory budget but does not run the selected check or write anything.
Apply performs exactly one check. Successful checks produce no incident
record; output is aggregate status, not the check's usual result payload.
A failed check creates a schema-v1 open incident with UTC observation time,
a generated reference, fixed command label, normalized check exit 1, and
unknown host/wider impact. It does not collect raw arguments, file paths,
contents, hashes, exception messages, environment or host identity.
No secret scanner; operand paths may still appear in shell history/argv.
Use a dedicated private receipt directory, not an arbitrary shared tree.

The existing retention publisher provides exclusive publication, fsync,
private permissions and exact readback. No source mutation or overwrite.
At most 256 directory entries are admitted (quiescent directory assumption;
this is not a concurrent quota). At the limit, refuse before checking;
review retention and evidence manually. No automatic deletion.

Exit 0: preview/check-passed. Exit 1: failure-recorded (the check failed
even though recording succeeded), failure-not-recorded,
failure-recording-uncertain, failure-staging-uncertain,
check-passed-cleanup-uncertain, refused, directory-budget, unsupported-operation
or unsupported-platform. A generated reference is returned for successful
or uncertain publication; reconcile the exact final name before retry.
Do not infer a raw subprocess exit code: check_exit is normalized by this
wrapper, not an external process. Parser failures, exceptions outside the
supported check errors, process interruption, and external CLI failures
are not automatically captured. Continue manual documented remediation.

Registry ucli.incident.observe: explicit-write, Linux-only,
required-unqualified; no remote execution or production authorization.
Existing Mesh validator grants do not authorize this command. Separate
approval-bound Mesh qualification remains required. No unattended
collection or retention-policy changes are authorized.

Once a supported check has completed, recording/setup failures preserve its normalized check_exit. Random/record construction failure after a failed check reports failure-not-recorded. A possible final publication reports failure-recording-uncertain with generated reference; a failed staging cleanup before publication reports failure-staging-uncertain without final reference. A successful check followed by directory-close failure reports check-passed-cleanup-uncertain (exit 1, check_exit 0). Review evidence privately; never blindly retry or delete. The directory-entry budget is quiescent and may temporarily include one additional staging alias during publication.
