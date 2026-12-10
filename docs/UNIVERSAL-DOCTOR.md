# Universal Doctor — local resource observations

Development candidate: `python3 -B -m ucli system doctor PATH`.

Inspect logical CPU count, capacity of one selected filesystem, and Linux
available memory using existing local readers. Select an existing trusted
local path; a remote or unresponsive filesystem can block OS queries. No
network probes, subprocess, package execution, service inspection, repair
or privilege elevation. No credentials. The report omits the supplied path
and raw errors; resource measurements can still be private.

A fixed advisory threshold of strictly below 10% available produces
attention; it is not a measured workload-specific capacity requirement.
Memory is unsupported outside Linux. Unavailable or unsupported checks
make the report incomplete. Overall status is attention if any observed
capacity is below threshold, otherwise partial if any check is missing,
otherwise observed. Exit 0 only for observed; 1 for partial or attention.
Neither exit status nor observed values certify system health or authorize
repairs. CPU count is not utilization. No swap, remote hosts, cgroup
capacity, service health, or live Mesh enrollment assessed. Mesh remains
required-unqualified; no remote path or execution input.

Tests cover thresholds, invalid readings, unsupported platforms, errors,
redaction and exit semantics. Revert the candidate to roll back source;
no installed changes.
