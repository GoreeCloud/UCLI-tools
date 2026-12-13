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
