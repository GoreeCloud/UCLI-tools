# UCLI sandbox — Linux development candidate

Native UCLI commands; the isolation engine is the trusted distribution
Bubblewrap executable, not a new kernel sandbox implementation.

    ucli sandbox status
    ucli sandbox run -- true
    ucli sandbox run -- python3 -I -B -c 'print("synthetic")'

Status performs a real fixed isolation probe. Run accepts only a system
executable basename followed by bounded arguments. It fails closed on root,
unsupported systems, absent/untrusted backend, or failed probe. No fallback,
privilege escalation, auto-install, remote command bridge, host workspace,
network sharing, persistent sandbox or credential injection. The profile
exposes read-only distribution /usr/bin and /usr/lib (and /usr/lib64 if present),
a private /proc and minimal /dev; a fresh 16 MiB /tmp is writable.
System runtime directories must not contain personal data. Environment is
cleared, stdin closed; do not pass secrets as arguments or print them.
JSON output includes exit code, timeout and bounded stdout/stderr; non-success
returns CLI exit 1. Each output file is bounded to 64 KiB, and per-process
CPU (5 s), address space (512 MiB), file size (64 KiB), descriptors (64),
process-count rlimit (2048 per real UID), core dump (0), and 10 s wall time
are configured. More restrictive inherited hard limits are retained.
A process limit is not an aggregate sandbox cgroup quota. The shared Linux
kernel and runtime are trusted. This candidate is for reviewed code only,
not hostile executables, malware analysis, arbitrary AI-generated code, or
multi-tenant isolation; aggregate limits and syscall policy require further
qualification. No guarantee of process-tree cleanup or full escape resistance
until host-specific stress testing completes.

## Mesh boundary
Both commands are registered with required-unqualified Mesh state.
Proposed versioned integration: permission-gated health/status projection only
(no argv, output, host path, environment, credential or remote execution).
Identity authorization, GoreeShield minimization, Wardveil policy, schema
validation and actual positive/denial/malformed/outage/recovery checks are
required before qualification. Production and remote execution are not authorized.

## Qualification
Run python3 -B -m unittest discover -s tests -v. Unsupported hosts must deny;
a skipped live test is not isolation evidence. Test each authorized host
before fleet activation; retain previous launcher and use normal protected-main
CI, dependency review and rollback gates. Never bypass host security settings
to enable the backend.



### Development incident UCLI-SANDBOX-20261206-01
Laptop Bubblewrap 0.10.0: --disable-userns initially failed without explicit
--unshare-user; adding the latter restored the fixed namespace probe. A
512-task per-real-UID RLIMIT_NPROC then caused EAGAIN during namespace setup:
the existing laptop user already had 1055 threads. Adjusted the candidate
ceiling to 2048, retaining tighter inherited limits; the fixed probe passed.
This is not sandbox-local task isolation. Do not change system-wide limits;
deny execution if the probe fails. Dedicated cgroup limits remain a release
gate. VPS has no Bubblewrap installed; do not run a weaker alternative.
