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
JSON output includes exit code, timeout, cleanup confirmation and bounded
stdout/stderr; non-success returns CLI exit 1. Profile offline-ephemeral-v2
requires a trusted non-root systemd user manager and cgroup v2, with a fresh
transient service per probe or execution. The fixed pre-execution guard
reads actual cgroup memory.max (at most 128 MiB), memory.swap.max (0),
pids.max (at most 32 tasks) and cpu.max (at most 50% of one logical CPU).
It also verifies NoNewPrivs. Missing or weaker controls deny execution.
Systemd's runtime ceiling is 12 s; the client enforces 10 s then requests
synchronous service stop and checks inactive/collected state. The service
kills its whole cgroup, including detached descendants. Per-process limits:
CPU 5 s, address space 512 MiB, files 64 KiB, descriptors 64, core dumps 0.
Each output stream is bounded to 64 KiB. Literal argv is preserved with
systemd environment expansion disabled. No uncontained fallback.
Systemd manager and distribution runtime are trusted. These are fixed
development defaults, not guarantees of protection from hostile code.
Syscall filtering, adversarial escape/cleanup testing, host-specific
provenance and wider workload profiles remain required. Do not pass secrets:
command metadata can be visible locally to the user manager or system logs.
If cleanup is not confirmed, the command reports failure; inspect only the
specific transient unit and allow the independent service runtime limit to
take effect. Do not reset unrelated services or weaken host security.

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
deny execution if the probe fails. Dedicated cgroup limits were subsequently implemented in v2; historical
512/2048 UID limits are no longer used. Do not run a weaker alternative.


### V2 qualification checkpoint — December 6, 2026
Authorized laptop: Bubblewrap 0.10.0, systemd 255, cgroup v2. Actual service
controller reads: memory.max=134217728, memory.swap.max=0, pids.max=32,
cpu.max=50000 100000. All 85 core tests passed, including literal argv,
timeout, output cap, detached synthetic child cleanup, and failure when
cleanup cannot be confirmed. No matching transient units remained after
the run. VPS Mesh now has distribution Bubblewrap 0.12.0 and systemd 257;
its owner user bus is absent, so v2 cannot be admitted there. No privileged
change, weaker fallback, or launcher activation was performed.
