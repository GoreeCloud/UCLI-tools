# UCLI sandbox — Linux development candidate

Native UCLI commands; the isolation engine is the trusted distribution
Bubblewrap executable, not a new kernel sandbox implementation.

    ucli sandbox status
    ucli sandbox run -- true
    ucli sandbox run -- python3 -I -B -c 'print("synthetic")'

Status performs a real fixed isolation probe. Run accepts only a system
executable basename followed by bounded arguments. It fails closed on root,
unsupported systems, absent/untrusted backend, or failed probe. No fallback,
privilege escalation, auto-install, remote command bridge, direct host workspace mount,
network sharing, persistent sandbox or credential injection. The profile
exposes read-only distribution /usr/bin and /usr/lib (and /usr/lib64 if present),
a private /proc and minimal /dev; a fresh 16 MiB /tmp is writable.
System runtime directories must not contain personal data. Environment is
cleared, stdin closed; do not pass secrets as arguments or print them.
JSON output includes exit code, timeout, cleanup confirmation and bounded
stdout/stderr; non-success returns CLI exit 1. Profile offline-ephemeral-v3
requires a trusted non-root systemd user manager and cgroup v2, with a fresh
transient service per probe or execution. The fixed pre-execution guard
reads actual cgroup memory.max (at most 128 MiB), memory.swap.max (0),
pids.max (at most 32 tasks) and cpu.max (at most 50% of one logical CPU).
It also verifies NoNewPrivs, seccomp mode 2 and an actual denial of an
otherwise harmless personality query (EACCES) before Bubblewrap starts.
Systemd installs a native-architecture syscall denylist covering debug,
raw I/O, reboot, swap, module, clock and obsolete syscall groups plus
bpf, userfaultfd, keyring operations and personality. The same harmless
denial is verified inside the sandbox status probe. This does not prove
every syscall in every version-dependent group is blocked. Mount calls
needed by the trusted namespace bootstrap remain available; there is
no claim of comprehensive adversarial containment. Missing or weaker
required controls deny execution.
Systemd's runtime ceiling is 12 s; the client enforces 10 s then requests
synchronous service stop and checks inactive/collected state. The service
kills its whole cgroup, including detached descendants. Per-process limits:
CPU 5 s, address space 512 MiB, files 64 KiB, descriptors 64, core dumps 0.
Each output stream is bounded to 64 KiB. Literal argv is preserved with
systemd environment expansion disabled. No uncontained fallback.
Systemd manager and distribution runtime are trusted. These are fixed
development defaults, not guarantees of protection from hostile code.
Comprehensive adversarial escape/cleanup testing, host-specific
provenance and wider workload profiles remain required. Do not pass secrets:
command metadata can be visible locally to the user manager or system logs.
If cleanup is not confirmed, the command reports failure; inspect only the
specific transient unit and allow the independent service runtime limit to
take effect. Do not reset unrelated services or weaken host security.

## Read-only curated workspace (development candidate)

    ucli sandbox workspace /absolute/private/workspace -- cat example.txt

Unlike ordinary run (no workspace), this command takes a bounded byte copy
of a deliberately prepared non-secret source directory. It never mounts the
live source. The directory must be absolute, caller-owned, owner-only,
quiescent, and not home or root. Descriptor-relative traversal rejects
symlink components, links, special files, hidden names, group/other-writable
entries, foreign ownership and cross-device children; file metadata is
checked before and after copying. Limits: 128 entries, 4 MiB aggregate
regular-file bytes, depth 8, ASCII names up to 128 characters. Copy modes
are private; executable bits and other metadata are not preserved. This is
not an atomic snapshot, secret detector, or adversarial filesystem boundary.
Same-device mounts and concurrent same-user activity are outside qualification.
Select only reviewed non-sensitive fixtures; no family data, secrets, or live
repository root. The snapshot is held in a private /tmp directory (which may
be disk-backed); no secure erasure or crash-time cleanup is promised.

The fixed internal copy path is mounted read-only at /workspace, with a fixed
in-sandbox guard checking the read-only flag and working directory before
executing the reviewed command. /tmp remains disposable writable storage.
No writeback, artifact export, remote bridge, or persistent workspace.
Normal context cleanup removes the copied tree, including on command failure.
Return includes aggregate input counts only, not original paths. Output may
contain explicitly read input, so do not pass confidential data.
No weaker fallback. Same V3 cgroup/seccomp profile and resource limits apply.

## Fixed offline Python development profiles

    ucli sandbox python-check /absolute/private/workspace
    ucli sandbox python-test /absolute/private/workspace

Both use the existing curated workspace copy and V3 containment, with
the same 4 MiB/128-entry/depth-8 bounds, 128 MiB memory, 32 tasks, 50%
single-CPU quota and 10 s client wall ceiling. No new backend or wider
privileges. The fixed interpreter invocation is python3 -I -B -S.
python-check compiles every copied .py file without importing it; an empty
collection or syntax failure is non-success. python-test compiles first,
then discovers test_*.py under the copied tests directory with standard
library unittest. The copied source root is explicitly admitted to
sys.path for reviewed test imports. Missing/empty or all-skipped suites
and failed tests return non-success. Output remains capped and local;
JSON adds development_profile (python-syntax-v1 or python-unittest-v1).
Tests themselves execute code: use only reviewed, non-secret fixtures.
Results are not tamper-proof attestations of untrusted tests. Do not
pass secrets or family data. No package download, installation, build
hooks, dependency resolution, artifact export, or source writeback.
This is a small Python development/test profile, not a general package
build or multi-language testing environment.

## Offline wheel integrity inspection

    ucli sandbox wheel-check /absolute/private/workspace

Select a private curated directory containing exactly one reviewed small
wheel, no other files. This intentionally narrow profile accepts simple
distribution-version-py3-none-any.whl, Wheel-Version 1.0, purelib true,
matching METADATA name/version and a complete SHA-256 RECORD. Based on
the PyPA wheel format specification:
https://packaging.python.org/en/latest/specifications/binary-distribution-format/
This is a conservative subset, not a general wheel compatibility validator.
No build, install, import, extraction, dependency resolution or network.
The fixed standard-library inspector runs entirely in the existing V3
read-only workspace sandbox. Outer input limit remains 4 MiB; ZIP limit
256 members, 1 MiB per member, 8 MiB total expanded, bounded ASCII paths.
Reject unsafe/ambiguous names, case collisions, file/directory collisions,
symlinks, special entries, encryption, unsupported compression, .data,
.pth and selected binary extensions, signatures and unsupported tags.
Verify every member against its declared SHA-256 and byte count; RECORD
itself must have empty hash and size. Return aggregate counts, no member
contents or names on rejection. A matching RECORD is internal consistency,
not publisher authentication, malware detection, license verification or
proof of package safety. The purelib declaration does not prove the package
contains no executable code. Independently verify provenance before use.
No change to existing resource limits or reviewed-input requirement.

## Explicit byte artifact export

    ucli sandbox export ROOT /absolute/private/output/result.bin -- cat fixture.bin
    ucli sandbox export --apply ROOT /absolute/private/output/result.bin -- cat fixture.bin

Default preview checks arguments, source directory ownership and destination
admission only: no backend probe, copy, command execution or file creation.
It is not a promise of successful execution. Place --apply before ROOT to
explicitly authorize execution and creation. Source must satisfy existing
reviewed non-secret curated workspace policy. Destination must be a new .bin
file in an absolute owner-only directory outside the source tree; descriptor-
relative no-follow traversal is used. Neither destination nor live source
is mounted. Capture exact stdout bytes (no UTF-8 replacement) only after
successful execution and confirmed service cleanup. Reject empty output,
non-success, timeout or either stream reaching its cap; 65,535-byte maximum.
No stderr or output contents returned in the export response. Private 0600
staging file, byte readback, fsync and atomic exclusive hard-link publication
on the destination filesystem; no overwrite even if a collision appears
after execution. Remove staging name and fsync directory. Return size and
SHA-256. Destination must support local hard-link publication and fsync.
If publication occurred but durability or cleanup is uncertain, report
failure and inspect the destination; never silently retry or overwrite.
Normal cleanup only, not secure erasure or crash recovery. Trusted quiescent
owner directories only; concurrent same-user modifications and mount aliases
are outside qualification. A digest is byte integrity, not provenance,
content safety or an execution attestation. Treat exported bytes as inert
untrusted data, never automatically open, install or execute them. No
credentials, personal/family data, remote transfer or wider artifact formats.

## Local lifecycle observation

    ucli sandbox monitor

One-shot, read-only observation of the trusted owner user manager. No
sandbox probe, payload execution, journal query, stop/reset, automatic
repair, scheduler or persistent receipt. Fixed systemctl list-units query
restricted to the sandbox service naming prefix; exact UUID-shaped names,
loaded records and recognized lifecycle states required. JSON is parsed
with duplicate-field and duplicate-unit rejection; timeout 3 s, read limit
64 KiB and at most 128 records. Manager descriptions are received in an
anonymous temporary file but not retained or returned. Output only gives
aggregate counts (active, transitioning, inactive, failed), observed,
idle and ok. Failed observations or failed service records return exit 1;
active or transitional services are not automatically failures. Idle is
a point-in-time absence of matching listed services, not proof of
historical cleanup, cgroup emptiness or protection from other processes.
A manager outage, malformed response or unknown state is not reported
as idle. No automatic cancellation, stale-age classification or recovery
deletion. Use status separately for live isolation admission. A monitoring
schedule, receipt retention and broader recovery need separate qualification.
No remote execution, host paths, argv, names, descriptions or output
contents exposed in the response. Mesh integration remains unqualified.

## Fixed offline flat-module wheel build

    ucli sandbox wheel-build ROOT /absolute/private/output/sample-1.0.0-py3-none-any.whl
    ucli sandbox wheel-build ROOT /absolute/private/output/sample-1.0.0-py3-none-any.whl --apply

Preview checks argument/directory admission only, without executing or
creating a file. Apply requires the reviewed private root to contain
wheel.json (exactly {"name":"sample","version":"1.0.0"}) and 1–32
lowercase flat .py modules including sample.py. Names and three-part
numeric versions use a restricted grammar; manifest max 1024 bytes,
source total max 48 KiB. No additional files, directories, setup.py,
conftest.py, dependencies, package discovery, build hooks or installation.
Compile for syntax only; never import fixture code. Fixed ZIP_STORED,
sorted entries, normalized timestamp and mode, generated WHEEL, METADATA
and complete SHA-256 RECORD; bounded output below 65536 bytes. Destination
basename must match manifest exactly; owner-only directory outside source,
exclusive private publication using existing export guard. No overwrite,
source writeback or live destination mount. Test with wheel-check in an
otherwise empty private output directory. A generated wheel contains
potentially executable Python code; do not install or execute it merely
because syntax, reproducibility or RECORD checks pass. No license,
dependency, publisher authenticity, compatibility or malware claim.
Not a general-purpose Python build backend, package installer or
arbitrary project build. Same existing isolation/cleanup limits.

## Mesh boundary
All sandbox commands are registered with required-unqualified Mesh state.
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

### Incident UCLI-SANDBOX-20261206-03 — VPS user session bus
Read-only VPS inspection: owner user manager active, linger yes, private
systemd socket present, distribution dbus-user-session 1.16.2-2 installed
and dpkg verification exit 0. The vendor dbus.socket is static, inactive,
and listens on the absent owner runtime bus socket. dbus.service is
inactive. Proposed scoped repair: start only the existing owner-user
dbus.socket (no privileged action, enablement, service restart, or
configuration change), check socket and transient service admission.
Do not stop the bus if other owner services begin using it.


Repair: started only the existing owner-user dbus.socket with the verified
owner runtime directory. Socket became active and the distribution D-Bus
service activated on demand. A fixed transient cgroup service probe passed.
No privilege escalation, persistent enablement, restart of unrelated services,
or installed UCLI change. Do not infer wider VPS health from this repair.

### V3 qualification checkpoint — December 6, 2026
Laptop: 88 core tests passed, including inherited seccomp denial inside
the payload and fail-closed admission when the syscall filter is removed
from the transient unit. All previous resource and cleanup tests passed;
no matching transient units remained. Syscall policy is a version-dependent
denylist, not a complete allowlist or hostile-code qualification.


### Workspace checkpoint — December 6, 2026
Laptop first synthetic fixture was group-writable under the existing umask;
snapshot admission correctly denied it. Set the fixture itself to mode 0600
(no host policy change), repeated the read/write-denial test successfully.
All 98 core tests passed, including 10 new workspace tests for bounds,
link/special-file denial, private root, independent copy, cleanup, no
fallback, read-only mount and no writeback.


### Fixed Python profiles checkpoint — December 6, 2026
Reconciled the registry conflict with main b664db5, retaining the
upstream synthetic-only credential naming qualification and sandbox
records. All 104 laptop core tests passed; six new profile tests cover
fixed invocation, CLI failure, compile without imports, invalid/empty
source, successful and failing isolated tests, zero/all-skipped denial,
read-only source, no network and no bytecode writeback. All eight
registry tests passed after reconciliation. No live source changed.


### Wheel integrity checkpoint — December 6, 2026
All seven targeted laptop tests passed: fixed invocation, valid synthetic
wheel not imported, corrupt hash/missing RECORD entry, unsafe paths and
extensions, link/case collision, expansion bound and unsupported metadata.


### Explicit byte export checkpoint — December 6, 2026
Laptop: 119 core tests passed, including eight new export tests for preview
without execution, unsafe/public destinations, existing and late collisions,
empty/failed/capped output, byte-preserving live capture and private mode,
explicit CLI apply. Original source remained unchanged. No matching transient
sandbox units remained. Export is a local explicit-write capability, with
Mesh required-unqualified and no remote execution.


### Local lifecycle checkpoint — December 6, 2026
Initial fixed JSON query verified on systemd 255 and 257. Laptop live
synthetic bounded sleep was observed active and then idle after confirmed
cleanup. No persistent service installed or unrelated service changed.

### Incident UCLI-SANDBOX-20261206-06 — Windows mocked lifecycle test
Hosted Windows CI on 3a70fe5 failed three mocked tests because Linux-only
os.getuid was invoked after mocking backend readiness. Corrected only the
mock fixtures to supply a synthetic manager environment; no platform gate
was relaxed. Live Linux tests still use the actual environment. Reconciled
main bb2de2f (Documentor source provenance) without overwriting its changes.

### Abrupt-client recovery and literal argument qualification — December 6, 2026
Synthetic Linux recovery tests verify literal percent and dollar specifiers,
empty arguments, quotes, tabs and newlines round-trip unchanged. An owned
test caller launches a uniquely named transient service with a fixed
30-second synthetic sleep; after observing its active cgroup populated=1,
the test kills only the caller. The independent 12-second service runtime
ceiling must drain that cgroup (absent or populated=0) and terminate the
service before the bounded observation deadline. Exact-unit teardown occurs
only after the recovery assertion. No production service is targeted.
This verifies one abrupt-caller-exit case, not host crashes, orphaned private
workspace snapshots, every cancellation path or general hostile workload
recovery. No automatic recovery action or new persistent monitor is added.

The main-branch reconciliation at 36a2458 preserves the UCLI package tree
829cc9b54705ad80ed405eb5930081f6ca201a05 pinned by draft Mesh PR #155.
The new coverage is test-only; no new runtime privileges or package changes.


### Independent kernel cleanup admission — December 6, 2026
The transient service explicitly uses the existing owner app.slice.
Before any reviewed payload executes, the fixed guard compares its
actual kernel cgroup path to the exact generated UUID service under the
standard user.slice/user-UID.slice/user@UID.service/app.slice hierarchy.
Unsupported layouts fail closed. After stop, require BOTH manager
inactive/not-found state and the corresponding kernel cgroup removed or
cgroup.events populated 0. A missing events file while its directory
exists, malformed populated field or inaccessible evidence is non-success.
Only the generated UUID-shaped unit may be stopped; no arbitrary service
control. No changes to controller limits or user manager configuration.
This strengthens normal cleanup checks, not host-crash or snapshot
recovery. Same trusted owner/systemd/kernel assumptions apply.

### Build profile development check — December 6, 2026
The first staged whitespace check rejected an extra trailing blank line in
sandbox_build.py. Removed only that trailing whitespace; repeated the check.
Six focused build tests passed, including reproducible bytes, existing wheel
integrity inspection and denied manifests, hooks, syntax and size.

### Security blocker UCLI-SANDBOX-20261206-07 — Bubblewrap CVE-2026-87766

Upstream GHSA-pxhw-h44j-8pfx (August 26, 2026) identifies versions
before 0.12.0 as affected by a sandbox-setup filesystem vulnerability.
Risk depends on the mount layout and attacker-controlled filesystem
content. Existing reviewed fixed-layout tests are not a security-fix
qualification. The laptop's 0.10.0-1~flatpak1~22.04.1 changelog dates
to August 2024; no patch evidence or exact configured APT archive.
Ubuntu reverted its initial security backport (USN-8779-2); do not
automatically switch to its 0.9.0-1ubuntu0.3 candidate. Debian DSA-6472-1
identifies VPS's 0.12.0-1~deb13u1 as fixed. Hold older backend admission
and return the PR to draft before implementing the correction. No
exploit testing, host package change, policy relaxation or compromise
claim.

References:
- https://github.com/containers/bubblewrap/security/advisories/GHSA-pxhw-h44j-8pfx
- https://ubuntu.com/security/CVE-2026-87766
- https://ubuntu.com/security/notices/USN-8779-2
- https://lists.debian.org/debian-security-announce/2026/msg00383.html

Correction: status and every actual execution require a strict successful
root-owned Bubblewrap version query at or above upstream 0.12.0. Unparseable,
prerelease, unavailable and older outputs deny admission; no user override,
automatic installation or implicit backport exception. Monitor remains a
read-only systemd inventory, not execution authorization. The version floor
is necessary for this disclosed vulnerability, not a general security or
provenance guarantee. Future version advisories and exact host approval
remain independent gates.

### Concurrent crypto source reconciliation — December 6, 2026
Protected UCLI main acef427 (PR #31) adds offline crypto reference and
runtime metadata. Three additive conflicts in README, CLI imports and
dispatch definitions, and the capability registry were explicitly
reconciled, retaining both sets of capabilities. No sandbox backend,
security floor, runtime policy or crypto implementation changed.
The older laptop backend remains denied; separate approved package
maintenance is required. Previous test results belong to previous exact
trees; qualify the combined source independently before admission.
