# SandboxLab and BrowserLab

Development preview for reviewed local workflows, not a hostile-code security boundary or production release. UCLI owns these reusable tools; Server Tools may consume qualified capabilities later. No host privilege changes, remote execution, automatic downloads or network-enabled browser session.

## Commands

Run from the checked-out source with `python3 -m ucli` followed by the command below. Use `--help` on each command for exact arguments.

- `sandbox probe`: run fixed namespace and filesystem checks.
- `sandbox python`: run reviewed private Python source using its independently retained SHA-256 pin.
- `sandbox plan`: validate a pinned pipeline without executing it or exposing its input.
- `sandbox run`: execute a pinned pipeline using only fixed native operations.
- `browser inventory`: fingerprint a private Chromium runtime tree; not proof of provenance.
- `browser fixture`: require the pinned tree and run a fixed JavaScript DOM rendering fixture.
- `browser render`: require a successful fixture before rendering reviewed, pinned local HTML.

Example pipeline JSON (schema version 1):

```json
{"schema_version":1,"stdin":"b\na\nb\n","stages":["sort-lines","unique-lines","count-lines"]}
```

Review the exact input bytes independently, retain their lowercase SHA-256 digest, and use a regular private single-link file. A digest checks content identity; it is not a digital signature or an authorization decision. Do not use secrets as input. The available stages are `sort-lines`, `unique-lines`, `count-lines`, `first-ten-lines`, `last-ten-lines`, `sha256`, and `base64-encode`. No shell, caller-selected executable or arbitrary flags. Up to eight stages; each receives a fresh sandbox and shares the pipeline execution deadline.

## Security and operational limits

Linux only; non-root; trusted merged-/usr host and system Bubblewrap. Required namespaces must work or execution is refused. Read-only system files, private temporary storage, isolated proc/dev/network/IPC/PID/user/UTS/cgroup namespaces, dropped capabilities, no ambient environment, no host workspace/home mount. Python and pipelines prohibit nested user namespaces. Browser keeps its own native Chromium sandbox mandatory; no `--no-sandbox` fallback. Browser bundle must be a reviewed private `chromium-NNNN/chrome-linux64` tree under the owner home. Inventory is a bounded deterministic tree fingerprint, not a signed attestation or an atomic snapshot. Do not mutate a runtime while in use.

Inputs limited to 128 KiB. Output admission under 1 MiB per stream; per-process file-size limit 16 MiB, CPU limit 15 seconds, descriptor limit 512, core dumps disabled; execution timeout 20 seconds. These are not aggregate cgroup resource quotas or a hardened adversarial-code service. Reviewed code can still be unsafe or disclose supplied data in output. No claim of host-kernel exploit resistance, strong multi-tenant isolation, production-safe execution, or general browser compatibility. Browser fixture and render each have bounded execution; no live site access, screenshot/PDF artifacts, or persistent profiles in this preview.

## Qualification

On the Home Server, Bubblewrap 0.10.0 passed fixed isolation checks and real tests for reviewed Python, host-file and host-loopback denial, clean environment, timeout and output limits. Effective capabilities were zero; NoNewPrivs=1. A real fixed native pipeline sorted/deduplicated/counted three input lines and returned 2.

The existing browser cache was refused for group-writable directories. A separate private staged copy of revision 1255 passed full-tree fingerprint admission (313 entries, 432681149 bytes). Actual Chromium startup reported `No usable sandbox!`; the nested user-namespace probe failed too. The precise host cause remains unresolved. Browser returns `browser-sandbox-unavailable`; rendering is not qualified. No host security settings were changed and no unsafe fallback was introduced. Bundle provenance, browser security review, and compatibility remain open. Unit tests simulate browser success and refusal; they do not establish working browser rendering.

## Governance and next gates

Static UCLI registry only. Mesh, Identity, Wardveil/GoreeShield and applicable UI/terminal integration qualification remains incomplete. No Open Sync state in this stateless preview. Anchor/production eligibility blocked. Before expanding to untrusted workloads or server/AI execution, establish independent threat review, aggregate resource enforcement, artifact policies, a supported browser sandbox environment, real rendering tests, reviewed runtime provenance, and scoped identity/Mesh contracts. Rollback through a reviewed source revert; no installation or service migration is part of this change.

## ResourceGuard and BrowserLab diagnostics — continuation

New owner-local commands (same reviewed-source Python invocation):

| Command | Result |
| --- | --- |
| `ucli sandbox guarded-probe` | Actual fixed namespace probe inside a transient user-systemd resource profile |
| `ucli sandbox guarded-python SCRIPT EXPECTED_SHA256` | Reviewed private Python under the same verified resource profile |
| `ucli sandbox guarded-run PLAN EXPECTED_SHA256` | Existing fixed native pipeline; every sequential stage receives a fresh resource-limited service and a shared execution deadline |
| `ucli browser doctor` | Fixed offline observation of nested user-namespace compatibility; does not start Chromium |

ResourceGuard is opt-in, Linux-only, non-root, cgroup v2 plus an existing authorized user systemd manager. Each execution creates a unique ephemeral service using trusted system-owned executables; does not install or enable anything. A fixed pre-exec program reads the actual new service cgroup, confirms memory.max <= 128 MiB, memory.swap.max = 0, pids.max <= 24, CPU quota <= 50% of one logical CPU, NoNewPrivs and zero effective capabilities before entering the existing Bubblewrap boundary. It refuses unsupported controls and never falls back to unguarded execution. Systemd applies 20-second service lifetime, five-second start timeout, two-second stop timeout, control-group cleanup, per-process CPU/file/descriptor limits and private umask. Each output stream must stay below 1 MiB; the service file-size limit is 1 MiB. The outer client has a 30-second timeout for individual jobs; a guarded pipeline shares a 20-second execution deadline. Admission/readback and bounded cleanup may extend total wall time. Results are withheld on any failed stage, deadline, failed admission or unconfirmed cleanup. Unit status and empty cgroup/PID metadata are read back; a randomly named unit must be absent before creation. Uncertain cleanup requires owner inspection, never automatic unguarded retry. No assertion of complete kernel attack, disk/I/O, multi-tenant, or remote workload containment.

Actual Home Server testing: all 19 resource-specific tests passed, including kernel-backed cgroup admission, reviewed Python, guarded native sort/dedup/count (returned 2), bounded thread creation refusal, deliberate allocation above the 128 MiB cgroup rejected, oversized output rejected, a synthetic shortened service lifetime test stopped a sleeping workload, and no matching transient services remained. The full suite with both opt-in runtime test flags enabled ran 408 tests, zero failures or skips. The first run identified two safety test failures (the stricter pre-creation and inactive-state checks had not been persisted); corrected those checks, then reran without relaxing assertions. Unit admission requires absence, and loaded/inactive cleanup requires explicit empty control-group and zero PID fields.

Browser diagnostic on the same host reports `uid-map-denied`, `nested_userns_available=false`, `apparmor_enforcement_observed=true`, `browser_launch_verified=false`. The actual fixed `unshare --user --map-root-user` inside the browser profile failed writing /proc/self/uid_map with Operation not permitted. The active profile was enforced; the exact policy rule responsible is not independently proven. Host unprivileged namespaces are enabled; this is not evidence that global security settings should be changed. No profile, kernel, privilege or browser flag change. Chromium rendering remains blocked; no alternative unsandboxed browser path. Next qualify a supported native browser profile with independently reviewed security controls on an authorized disposable environment. No browser, server, Mesh or production admission follows from the diagnostic.

Reproduction (reviewed checkout, authorized Linux fixture only):
```sh
python3 -B -m ucli sandbox guarded-probe
python3 -B -m ucli browser doctor
UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_resource_guard.py -v
UCLI_SANDBOX_RUNTIME_TESTS=1 UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -q
```
Browser doctor exits 1 for denied/unsupported compatibility. The runtime tests require a functioning user systemd manager, cgroup v2 and Bubblewrap; they intentionally create only short-lived synthetic units. No service deployment or dependency installation. Four new registry entries remain Mesh-unqualified with no remote execution. MIPS/Anchor, provenance, security review, signed release and browser acceptance gates remain open. Rollback via reviewed source revert; no durable job state to migrate.
