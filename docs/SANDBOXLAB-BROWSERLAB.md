# SandboxLab and BrowserLab

Development preview for reviewed local workflows, not a hostile-code security boundary or production release. UCLI owns these reusable tools; Server Tools may consume qualified capabilities later. No host privilege changes, remote execution, automatic downloads or network-enabled browser session.

## Current requirements and known limits

The later sections keep the development history. These points apply now:

- Bubblewrap 0.12.0 or newer is required. Older versions are refused before
  anything runs, including hosts that passed earlier checks with 0.10.0.
  `ucli crypto discover` and `ucli crypto signatures` follow the same rule.
- The guarded browser profile is `browserguard-v2`: 1 GiB of memory, no swap,
  256 tasks and two CPUs.
- Prefer the `guarded-` commands. `sandbox python`, `sandbox run` and
  `browser system-render` are isolated but have no total memory or task limit.
- `capture-png` and `capture-pdf` fail with `engine-failed` when the page has
  an image that is missing or on a network address. Embed images in the page.
- A script stopped by a memory or time limit also reports `engine-failed`.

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

## Replay and system Chromium backend — development continuation

| Command | Purpose |
| --- | --- |
| `ucli sandbox record PLAN PLAN_SHA256` | Execute the reviewed fixed-operation ResourceGuard pipeline; emit digest-only stage witness |
| `ucli sandbox replay PLAN PLAN_SHA256 RECEIPT RECEIPT_SHA256` | Explicitly run the exact reviewed plan again and compare independently retained witness |
| `ucli browser system-inventory` | Fingerprint fixed root-owned `/usr/lib/chromium` installation |
| `ucli browser system-fixture BROWSER_SHA256` | Run the fixed JavaScript fixture with the system runtime pinned |
| `ucli browser system-render HTML HTML_SHA256 BROWSER_SHA256` | Render reviewed private HTML after the fixed fixture passes |

Replay executes only the existing seven fixed native operations (one to eight stages) under ResourceGuard; no general script replay, shell, external URL, user-selected executable, job persistence, or automatic retry. A successful record contains a versioned witness of the plan digest, resource profile, ordered operation IDs, output byte counts and SHA-256 digests. Canonical JSON and a domain-separated SHA-256 witness digest support exact continuity checks; this is unsigned evidence, not provenance, an approval, or an environment pin. The original plan and receipt must be separately reviewed, retained as owner-private 0600 regular single-link files, and individually SHA-256 pinned. The receipt's complete schema and witness digest are checked, duplicate fields denied, and plan digest and stage order must match before any execution. A divergence returns stage indexes without raw output or newly observed digest values; any failed stage withholds the partial witness. Both actions execute real jobs; there is no implicit replay or network. No source paths or payload text are retained in witness output. Digests and lengths can still expose information about guessable content: use synthetic or nonsecret reviewed data and retain receipts privately. Caller owns storage and lifecycle; do not overwrite an existing receipt.

Example, from reviewed source in a new owner-private fixture directory:
```sh
umask 077
set -C
printf '%s\n' '{"schema_version":1,"stdin":"b\na\nb\n","stages":["sort-lines","unique-lines","count-lines"]}' > plan.json
plan_sha=$(sha256sum plan.json | cut -d' ' -f1)
python3 -B -m ucli sandbox record plan.json "$plan_sha" > witness.json
# Independently review witness.json and record its actual digest.
receipt_sha=$(sha256sum witness.json | cut -d' ' -f1)
python3 -B -m ucli sandbox replay plan.json "$plan_sha" witness.json "$receipt_sha"
```
Run with the source checkout available on the Python module search path, or invoke from the reviewed checkout with the private file paths; the sample does not install anything. On mismatch do not automatically change pins or retry; inspect runtime, plan and receipt independently.

System Chromium backend explicitly selects the fixed system installation, never an alternate arbitrary binary or unsandboxed fallback. It requires root-owned, non-group/world-writable ancestors and a strict bounded regular-file tree (no symlinks, hard links, privileged modes or special entries), domain-separated from the owner-private Playwright-style bundle fingerprint. Each render checks the approved tree digest before and after execution. Root-owned system dependencies are trusted, but shared libraries, fonts, kernel and whole host are not fully pinned; package publisher provenance and vulnerability qualification remain separate. Browser flags retain Chromium native sandboxing, with private outer namespaces, offline networking, fresh temporary profile, bounded input/output and per-process limits; no independent renderer-native sandbox attestation or aggregate browser cgroup qualification claimed. Render input must be reviewed owner-private HTML, not arbitrary hostile pages. No remote URL, browser endpoint, credentials or production use.

Pre-implementation isolated VPS Ecosystem synthetic check: Debian Chromium 156.0.8078.149-1~deb13u1, Bubblewrap 0.12.0, existing installed files only. Package integrity verification (dpkg -V chromium chromium-common) emitted no differences. Nested UID namespace mapping succeeded in unchanged Bubblewrap profile and actual fixed local JS marker rendered (exit 0). A separate internal chrome://sandbox DOM probe returned no output, so native renderer sandbox status is not independently attested. Home Server profile still reports UID mapping denied. Neither host was reconfigured, no packages installed. These are local runtime observations, not browser release acceptance.

Home Server continuation tests: 422 discovered, 420 passed, two opt-in system-browser runtime tests skipped; focused 14 discovered, 12 passed, two skipped (including actual ResourceGuard record/replay match and denied tamper cases). Run exact system-browser tests only on an authorized compatible disposable fixture environment:
```sh
UCLI_SYSTEM_BROWSER_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_sandbox_replay_browser.py -v
```
Both new families remain Mesh-required-unqualified and local-only. Open Sync does not apply to stateless output; optional future durable state needs explicit privacy, synchronization and recovery qualification. Other applicable MIPS, independent review, browser provenance, signatures and release gates remain outstanding.

## BrowserGuard and Capture — guarded system browser development

| Command | Function |
| --- | --- |
| `ucli browser guarded-fixture BROWSER_SHA256` | Verify the fixed JS fixture in a fresh cgroup-bounded offline browser |
| `ucli browser guarded-render HTML HTML_SHA256 BROWSER_SHA256` | Render reviewed private HTML after guarded fixture admission |
| `ucli browser capture-png HTML HTML_SHA256 BROWSER_SHA256 OUTPUT` | Create a new private 1280×720 PNG |
| `ucli browser capture-pdf HTML HTML_SHA256 BROWSER_SHA256 OUTPUT` | Create a new private PDF |

BrowserGuard is an explicit additional local-only system Chromium path, not a change to existing unguarded-preview commands or an automatic fallback. Reuses the same Bubblewrap isolation and native Chromium sandbox flags, independently reviewed tree pin checked before and after execution, and ResourceGuard's transient service admission and cleanup. Fixed profile `browserguard-v1`: cgroup memory.max <= 1 GiB, memory.swap.max = 0, pids.max <= 128, CPU quota <= two logical CPUs, no effective capabilities, NoNewPrivs. Systemd 30-second service runtime, 5-second start, 2-second stop, control-group termination, per-process 20-second CPU and 4 MiB file-size limit, no core dumps; 40-second outer execution timeout plus bounded admission, cleanup and runtime hash overhead. Each output stream must be below 4 MiB. This does not qualify adversarial code, native renderer sandbox attestation, complete host pinning, or aggregate disk/I/O containment.

The first disposable VPS profile trial (768 MiB/96 tasks/one CPU) exited 137 before rendering; cleanup confirmed, exact terminating cause not established. Second synthetic profile (1 GiB/128 tasks/two CPUs) successfully rendered the fixed JS fixture, exit 0 and cleanup verified. Neither trial changed existing services or host security policy. The existing CLI resource profile remains 128 MiB/24 tasks/50% CPU, not expanded. Home Server's earlier native browser incompatibility remains; systemd user manager degraded state on VPS was observed before tests, not diagnosed or altered.

Capture accepts only owner-reviewed private digest-pinned HTML, not arbitrary URLs or untrusted pages. Every capture requires a successful guarded fixed fixture first. Chromium writes only into the sandbox's private bounded tmpfs; a fixed wrapper reads the bounded artifact and returns bytes, never mounting the host destination. PNG checks envelope, 1280×720 IHDR, bounded chunk count, CRCs and final IEND; PDF checks version header and EOF envelope only, not full PDF validation or safe content. No output payloads or destination paths included in successful receipt; digest, size, format and PNG dimensions are returned. Use an absolute canonical output path with matching lowercase extension in an existing 0700 directory owned by the current user. The new file is 0600. Existing destinations (including symlinks), unsuitable directories, failed fixtures, invalid artifact envelopes and drift refuse. Staging writes and exact readback precede a same-directory exclusive hard-link publication; destination identity and contents checked again. Directory identity is rechecked. Never overwrite, never automatically delete final output after uncertain publication; inspect owner-private directory and receipt before retry. The local trusted-owner assumption still applies to path races, crash recovery and same-user interference.

Home Server full suite with original opt-in runtime flags: 432 discovered, 429 passed, 3 compatible-browser skips; 10 new tests, 9 passed and 1 compatible-browser skip. Existing 19 ResourceGuard tests passed unchanged. Test on a verified compatible disposable Linux host using `UCLI_BROWSER_GUARD_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_browser_guard.py -v`. No installed upgrade, browser server, remote grant, service deployment or MIPS qualification. Protected source revert is rollback; retain owner artifacts unless explicitly authorized to remove them.

## BrowserGuard v2, Inspector and assertion automation

Phase 4 exact head `67251d667449e63efb81e33b00f3a471a9ab7ba6` passed all six hosted required checks. Actual VPS live suite failed in capture (9/10 passed). Guarded PDF reproduction: exit 1 after 24.21 seconds, zero output, Chromium repeatedly reported pthread_create Resource temporarily unavailable, then the fixed wrapper timed out; cleanup confirmed. Isolated synthetic retest changed only TasksMax 128 to 256, preserving 1 GiB memory, zero swap, 200% CPU, 30-second service lifetime, output and native sandbox flags; PDF succeeded in 1.13 seconds, 7155 bytes, envelope verified, no thread error, cleanup confirmed. This supports task-ceiling incompatibility on this fixture, not universal resource sizing. The revised fixed profile is explicitly versioned `browserguard-v2`, and admission code verifies the 256-task ceiling. CLI ResourceGuard remains unchanged. No host policy modification or package installation.

| Command | Function |
| --- | --- |
| `ucli browser inspect HTML HTML_SHA256 BROWSER_SHA256` | Count structural elements of an actual guarded rendered DOM snapshot |
| `ucli browser automate HTML HTML_SHA256 BROWSER_SHA256 PLAN PLAN_SHA256` | Execute one guarded render and assert pinned structural expectations in order |

Inspector uses Python's standard HTMLParser on the serialized rendered DOM, not Chromium's accessibility tree, computed visibility or live DOM interaction. Maximum 4 MiB exclusive, 20,000 elements, 2,048 distinct supported ASCII IDs, fixed tag vocabulary. Counts elements, selected tags, duplicate supported IDs and images without an alt attribute. No page text, raw DOM, ID strings, hrefs or field values returned. This is limited structural evidence, not accessibility certification.

Automation is a bounded assertion workflow over one observed DOM snapshot; not live click/type navigation, arbitrary JS injection, arbitrary CSS selectors, remote debugging or a persistent session. Private owner-0600 JSON plan must be independently SHA-256 pinned and exact schema, duplicate keys rejected, 1–16 steps. Each step is either `assert-tag-count` for the fixed supported tags or `assert-id-count` for a literal ASCII ID of 1–64 characters beginning with a letter. Expected count must be an integer 0–20,000. For example:

```json
{"schema_version":1,"steps":[{"operation":"assert-tag-count","target":"button","expected_count":1},{"operation":"assert-id-count","target":"dynamic","expected_count":1}]}
```

Invalid plans fail before browser execution. Failed assertions return only first failed step index and completed count, no observed values or partial DOM; success returns pinned input/plan and observed DOM digest with count. Any failed guarded fixture/render or cleanup withholds inspection evidence. Outputs remain owner-local and unsigned. No external browsing or hostile HTML qualified. All new registry commands remain Mesh-required-unqualified. Local Home Server suite: 440 discovered, 436 passed, four compatible-browser opt-in skips. Inspector tests: eight discovered, seven passed, one opt-in skip. Reproduce real guarded capture/inspection on verified compatible VPS using `UCLI_BROWSER_GUARD_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p 'test_browser_*.py' -v`; retain explicit opt-in for the separate unguarded-system browser tests. Exact final VPS results recorded on draft PR and canonical CLI records when observed. No release/merge/install.

## SandboxLab Workspace — bounded multi-file workflows

| Command | Function |
| --- | --- |
| `ucli sandbox workspace-plan ROOT PLAN PLAN_SHA256` | Verify private inputs and ordered dependencies without executing |
| `ucli sandbox workspace-run ROOT PLAN PLAN_SHA256` | Execute a reviewed ephemeral file workflow and return a result digest |
| `ucli sandbox workspace-export ROOT PLAN PLAN_SHA256 RESULT_SHA256 OUTPUT` | Explicitly rerun and exclusively publish only a digest-matched text result |

Use an existing canonical absolute owner-0700 input directory; each selected file is a single-link owner-0600 UTF-8 regular file with an independently approved SHA-256, at most 128 KiB each and 256 KiB aggregate. No directory enumeration, recursive import, host mount, symlink, hardlink or arbitrary executable. The private independently pinned plan is versioned JSON with exact fields, duplicate keys refused, 1–8 inputs and 1–16 ordered steps. Names are simple ASCII .txt basenames beginning with a letter. Each step creates a new named file; dependencies must already exist, duplicate references, forward dependencies and overwrites are denied. Result must be the final generated file. Supported operations: concat (1–8 inputs, exact byte concatenation without inserted separators), sort-lines, unique-lines (adjacent duplicates), count-lines (newline count), sha256 (native stdin digest output). All except concat take exactly one input. Example schema (replace each SHA with the actual independently reviewed input digest):

```json
{"schema_version":1,"files":[{"name":"a.txt","sha256":"ACTUAL_A_SHA"},{"name":"b.txt","sha256":"ACTUAL_B_SHA"}],"steps":[{"operation":"concat","inputs":["a.txt","b.txt"],"output":"joined.txt"},{"operation":"sort-lines","inputs":["joined.txt"],"output":"sorted.txt"},{"operation":"unique-lines","inputs":["sorted.txt"],"output":"result.txt"}],"result":"result.txt"}
```

Input bytes are copied through bounded JSON/base64 stdin into a fresh private tmpfs directory by fixed trusted source, never mounted from the host. The original 128 MiB/24-task/50%-CPU/zero-swap ResourceGuard profile and private namespaces are unchanged. Each derived file is at most 256 KiB, at most 16 generated files; per-operation native subprocess timeout five seconds, service lifetime 20 seconds and outer timeout 30 seconds plus bounded admission/cleanup. Only the final result bytes cross the sandbox boundary; run returns digest and length, never text. Export explicitly reexecutes the same pinned plan, compares an independently retained expected result digest, and uses the existing exclusive staged publication/readback helper in a separate existing 0700 output directory (absolute canonical .txt path, new 0600 file). Refuses prior destination, mismatched result, failed cleanup, altered input, and invalid plans. No automatic retries, final deletion, sync or durable session. Same-user/host trust and crash-recovery limitations of existing publication helper apply; receipt is unsigned and digests may disclose guessable content. No secrets or untrusted workloads.

Home Server: 451 discovered, 447 passed, four compatible-browser runtime skips; focused Workspace 11/11 passed with actual guarded two-input concat/sort/dedup, independently pinned export, original file readback, permissions and negative contract tests. Phase 5 exact head passed all six hosted required checks before this change. No additional dependency, installation, production grant, remote access, MIPS integration or release. Reproduce focused test with `UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_sandbox_workspace.py -v`.

## BrowserLab interactive — private DevTools pipe development

| Command | Function |
| --- | --- |
| `ucli browser interactive-fixture BROWSER_SHA256` | Test a fixed local text-entry, button activation and assertion workflow |
| `ucli browser interact HTML HTML_SHA256 BROWSER_SHA256 PLAN PLAN_SHA256` | Run a separately pinned bounded local DOM action plan |

Uses Chromium's existing DevTools pipe (NUL-framed JSON, browser fd 3/4), not a new protocol or remote TCP/WebSocket debugging endpoint. Reference: https://chromium.googlesource.com/chromium/src/+/main/components/devtools/SECURITY.md and https://chromedevtools.github.io/devtools-protocol/ (Target, Page, Runtime). No new package or external CDP listener. Fixed controller and Chromium execute together inside BrowserGuard v2, native sandbox flags retained, existing cgroup admission and cleanup, root-owned tree pin before and after execution, fresh private profile. Private reviewed HTML bytes written only to the sandbox tmpfs; explicit local fixture URL and isolated JavaScript world. Protocol budget 23 seconds, 512 received frames, 4 MiB total received bytes, 1 MiB receive buffer, outer existing BrowserGuard deadline. Browser closed and child reaped before output, failed cleanup withholds output. No raw CDP traffic, DOM, entered text or page values in receipts. The existing trusted-owner, reviewed HTML and runtime trust requirements still apply; no adversarial workload or native renderer attestation claim.

Plan is separately pinned private 0600 JSON, exact schema v1, 1–12 steps. Literal ASCII IDs only, unique matching element required, no arbitrary selector or user-supplied expression. Supported operations: fill-text (enabled non-readonly text/search input; programmatic input/change events), click-button (enabled type=button only), assert-value (text/search input), assert-text (exact textContent). Text fields at most 512 characters, no ASCII control characters below 32. No password entry, arbitrary JS, uploads, user-directed URL navigation or external browsing. These are programmatic DOM events, not trusted physical input; pages can themselves execute reviewed scripts and may change DOM or attempt navigation. Check the exact local document before actions and after the final action, fail closed on protocol errors, stop at first failed action, report only completed count. No persistent or shareable session. Use nonsecret fixtures only.

```json
{"schema_version":1,"steps":[{"operation":"fill-text","target":"entry","text":"fixture"},{"operation":"click-button","target":"apply"},{"operation":"assert-text","target":"result","text":"fixture"}]}
```

Home Server initial regression 457 discovered, 452 passed, five compatible-browser opt-in skips; focused 6 discovered, five passed, one live skip. Prior Phase 6 all six required hosted checks passed. Run on compatible authorized fixture host: `UCLI_BROWSER_INTERACT_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_browser_interact.py -v`. Actual runtime evidence must be confirmed separately before qualification. Existing commands unaffected; no installation, production, remote execution, release or MIPS qualification.

## SandboxLab AgentRunner — explicit fixed-capability admission

| Command | Function |
| --- | --- |
| `ucli sandbox agent-inventory` | List the narrowly admitted capability catalog and limits |
| `ucli sandbox agent-plan ROOT PLAN PLAN_SHA256` | Validate all pinned job plans and inputs without execution |
| `ucli sandbox agent-run ROOT PLAN PLAN_SHA256 ADMISSION ADMISSION_SHA256` | Explicitly execute admitted fixed jobs and verify expected output digests |

This is a deterministic local execution primitive for reviewed agent-generated plans, not an AI agent, model integration, remote broker or delegated identity authority. Only existing guarded native pipelines (`ucli.sandbox.guarded-run`) and ephemeral Workspace execution (`ucli.sandbox.workspace-run`) are admitted. No generic registry dispatch, arbitrary Python, browser actions, shell, nested AgentRunner, host export, remote access, network, unattended scheduling or persistent sessions. The existing ResourceGuard 128 MiB/24-task/50%-CPU/zero-swap profile is unchanged.

Use an existing canonical owner-0700 input directory; child plan names are simple ASCII .json basenames. All selected plans, admission file and text inputs must be private single-link owner-0600 regular UTF-8 files with independently retained SHA-256. Exact schema v1, duplicate keys refused. Maximum four jobs, sixteen transient launches (one per native stage, one per workspace), 512 KiB aggregate input bytes. Each job has capability, plan, plan_sha256, result_sha256; the result pin is the independently expected digest of final raw output. Preflight loads all reviewed bytes before any execution and checks total budget. Admission is a separate exact schema v1 record with plan_sha256, sorted unique capabilities exactly matching requested capabilities, max_launches 1–16 sufficient for the plan, execution_seconds 1–60. It is unsigned review evidence, not an authentication or authorization credential; trusted owner retains responsibility for independent digest approval. No cross-job output injection or dynamic selection.

Example plan (replace digest placeholders with actual independently reviewed pins):

```json
{"schema_version":1,"jobs":[{"capability":"ucli.sandbox.guarded-run","plan":"pipe.json","plan_sha256":"ACTUAL_CHILD_PLAN_SHA","result_sha256":"EXPECTED_RESULT_SHA"}]}
```

Example admission:

```json
{"schema_version":1,"plan_sha256":"ACTUAL_RUNNER_PLAN_SHA","capabilities":["ucli.sandbox.guarded-run"],"max_launches":1,"execution_seconds":30}
```

Sequential execution under one monotonic launch/execution budget, each subprocess timeout at most remaining budget or 30s; actual admission/cleanup and input preflight overhead may extend total wall-clock time. Existing 20s service runtime and cleanup checks retained. Deadline checked before launches and after guarded execution; no new job after expiry. Stop on first failed job, timeout, unconfirmed cleanup or mismatched result. Failure returns only completed count and available failed job index, no partial witness/raw output. Success returns plan and admission pins, ordered capability/result digest/byte counts and a domain-separated SHA-256 of canonical witness JSON. Witness is not a digital signature, trusted provenance or proof of identity; digest and length may disclose guessable inputs, use nonsecret reviewed data. No output export or host data modification. No replay-prevention or one-time admission claim; explicit repeated invocation may run the same approved job again.

Home Server focused 11/11 passed with actual mixed native/Workspace execution and unchanged original inputs, full suite 468 discovered, 463 passed, five existing browser runtime skips. Phase 7 all six hosted checks passed. Reproduce `UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_agent_runner.py -v`. No new runtime dependency, install, production, remote grant, release or MIPS qualification. Exact VPS evidence separately recorded when observed.

## AgentRunner v2 — local guarded BrowserLab admission

Existing agent-inventory, agent-plan and agent-run commands remain the interface (30 combined commands). Version-1 plans and admissions remain CLI-only and retain the version-1 witness digest domain. Version-2 plans require exactly one `ucli.browser.guarded-render` job, optionally mixed with the existing two CLI capabilities. Same private pinned parent/child plan format and expected result SHA-256; the browser child is a separately pinned schema-v1 JSON object with exactly `schema_version`, `html` (simple ASCII .html basename), `html_sha256` and `browser_sha256`. HTML is owner-private UTF-8, single-link and at most 128 KiB. The v2 admission must have the original exact fields, schema_version 2, plus browser_sha256 matching the child and integer max_browser_launches exactly 2. Capabilities remain sorted exact requested set. A browser job counts two launches against the existing 16-launch ceiling (fixed compatibility fixture then reviewed render); four jobs/512 KiB total input/60s maximum execution budget remain. The browser profile is existing BrowserGuard v2 (1 GiB/256 tasks/200% CPU/zero swap/30s service lifetime); CLI profile unchanged.

Preview validates structure and pinned inputs without execution or runtime fingerprinting. Run verifies admission and the browser tree before any job launch. Before and after each browser invocation recheck the tree pin; only the fixed local offline browser profile and fixture marker are accepted. Browser subprocess timeout capped by remaining shared execution budget and 40s; check deadline again after verification/cleanup, preserve non-complete failure status. Preflight, bounded admission and cleanup overhead may extend total elapsed time; not a hard end-to-end deadline. No fixture success means no render. Compare the raw UTF-8 serialized DOM SHA-256 to independently specified expected result. No raw DOM returned. v2 witness includes browser pin, profile and two browser launches; canonical digest domain ucli-agent-witness-v2. Stop and withhold all witness evidence on mismatch, expiry, refusal or failure. No dynamic selection, interactive browser actions, downloads, capture/export, arbitrary Python, remote dispatch, new host writes, autonomous scheduling or identity grant. No additional runtime dependency.

Home Server regression 477 discovered, 471 passed and six compatible-browser opt-in skips; new focused 8/9 passed, one live skip. Existing CLI-only admission remains tested. Reproduce live mixed browser workflow on qualified fixture host with `UCLI_AGENT_BROWSER_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_agent_browser.py -v`. Full provenance, renderer attestation, independent review, signing, Mesh and other applicable MIPS qualification remain outstanding. Grid remote execution remains disabled. No installation, merge or release.

## BrowserLab Grid — local dependency-aware queue

| Command | Function |
| --- | --- |
| `ucli browser grid-inventory` | Discover local scheduling and resource limits |
| `ucli browser grid-plan ROOT MANIFEST MANIFEST_SHA256` | Validate all pinned inputs and preview deterministic job order |
| `ucli browser grid-run ROOT MANIFEST MANIFEST_SHA256 ADMISSION ADMISSION_SHA256` | Execute explicitly reviewed local queue and compare expected DOM digests |

This is an owner-local synchronous scheduling primitive, not a distributed grid, service, remote worker or persistent queue. Maximum three guarded render jobs, six transient launches (each job independently runs the fixed compatibility fixture and then reviewed render), 384 KiB aggregate input, 120 seconds shared execution budget plus preflight/admission/cleanup overhead. One active job per invocation, not a host-wide concurrency guarantee. Reuses existing AgentRunner guarded-render implementation and BrowserGuard v2 (1 GiB/256 tasks/200% CPU/zero swap/30s service lifetime). No new dependencies or host writes, no remote dispatch, autonomous scheduling, capture, interactive control, arbitrary code or retry.

Manifest exact schema v1: browser_sha256 and jobs. Each job requires id (simple ASCII identifier, at most 32 characters), priority (integer 0–9, higher runs first among ready jobs), depends_on (unique existing job IDs, no self-reference or cycles), html (simple .html basename), html_sha256 and independently specified result_sha256 (raw serialized DOM). All job inputs are private pinned owner-0600 single-link UTF-8 files, maximum 128 KiB each, in canonical existing owner-0700 input directory. Dependencies define execution order only; no output injection or shared browser state. Equal priorities retain manifest order among ready jobs. All graph and input validation completes before any execution; preview does not fingerprint the runtime. Separately pinned private exact schema-v1 admission has manifest_sha256, browser_sha256, max_jobs, max_launches, max_concurrency (exactly 1), execution_seconds (1–120). This is unsigned local review evidence, not authenticated authorization or a one-time grant.

Run checks the runtime pin before execution and reuses the before/after verification and remaining-budget browser guard for every launch. Stops on any failure, timeout, result mismatch or unconfirmed cleanup, including independent jobs not yet started. On failure returns completed count and available failed job ID, no partial witness. On complete, ordered job IDs, result SHA-256/lengths and manifest/admission/runtime pins are included in a canonical digest-only witness (domain ucli-grid-witness-v1). No raw DOM, paths or page values. Review job IDs and use nonsecret inputs; digests may disclose guessable contents. No durable session, retry, replay protection, signature or hostile workload qualification.

Home Server full regression 488 discovered, 481 passed, seven compatible-browser opt-in skips. Focused 11 discovered, 10 passed, one live skip; graph, admission, deadline, failure and witness tests passed. Phase 9 all six hosted checks passed. Run compatible fixture test with `UCLI_BROWSER_GRID_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_browser_grid.py -v`. Exact VPS evidence recorded separately once observed. Distributed Grid remains blocked on qualified Mesh, Identity, Wardveil, GoreeShield and independent security/resource admission; no release or installation.

## Security qualification pass 1 — effective limits, cleanup and publication

Phase 10 exact head 0b85a5c0e781d6889dc2d44fa87b0057296909f3 passed all six hosted required checks. This review addresses three verified implementation gaps, not a comprehensive independent security audit. ResourceGuard now requires all five requested systemd cleanup fields exactly once, inactive state, empty cgroup and zero PIDs, including for not-found units. Missing, duplicate or inconsistent evidence refuses execution or result release. Effective cgroup admission additionally checks soft/hard file-size, CPU, core and file-descriptor ceilings, zero effective/permitted/inheritable capabilities, and private umask. Existing limits unchanged. Exit 71 is ambiguous between admission and payload, now reported as resource-admission-or-engine-refused. Output size and successful bytes are read only after cleanup succeeds; late output exceeding limit is withheld. Manager readback is not independent kernel-wide cleanup or crash recovery proof.

Shared capture/Workspace publication no longer silently conceals failed stage cleanup: stage-cleanup-unconfirmed before final link, publication-unconfirmed afterward; verify staging inode before cleanup and fsync the directory. Never delete uncertain final artifact or replacement inode. Owner should inspect private destination on uncertainty; no automatic retry or rollback. Same-user concurrent mutation and crash limitations remain. Added scoped root AGENTS.md without copying private policies.

Home Server full 492 discovered, 485 passed, seven compatible-browser skips. ResourceGuard 21/21 including actual refusal of disposable units with intentionally mismatched LimitNOFILE or UMask (no payload executed); BrowserGuard 11/12 with one real browser skip. Negative tests cover incomplete/duplicate readback, late output cap, and simulated failed stage unlink before/after publication. No increase to production execution permissions, no new dependency, no install. Native renderer attestation, full runtime provenance, hostile workload qualification, independent security review, signing, applicable MIPS, and distributed execution remain open. Exact VPS evidence and hosted CI tracked in draft PR.

VPS portability correction: initial hardening head b9098969c32c374b730a2b4ff6e7eb0f8c5c073e failed 15/492 full opt-in tests because existing VPS user services retained a nonzero inheritable capability mask, although effective/permitted masks were zero and all observed rlimits/umask matched. Both authorized hosts already provide root-owned executable /usr/bin/setpriv from util-linux; use its existing capability-drop and no-new-privileges flags within each transient service before fixed admission (not a host configuration change). Admission verifies CapEff, CapPrm, CapInh and CapAmb all zero. No fallback or weakened limits. An unavailable/untrusted setpriv refuses guarded execution. Existing system runtime dependency now explicit; no package installation. Corrected Home Server full 485/492 passed, seven browser opt-in skips. Full corrected VPS evidence to be recorded independently.

## Native renderer control observation

`ucli browser renderer-probe BROWSER_SHA256` runs only the fixed interactive fixture, with the pinned system Chromium tree and existing BrowserGuard v2. The existing private CDP pipe obtains a bounded SystemInfo.getProcessInfo inventory; the fixed controller reads selected kernel /proc process status fields, verifies the browser PID corresponds to its child, checks reported process identities and bounded counts, and requires all observed browser/renderer effective, permitted, inheritable and ambient capability sets zero and NoNewPrivs=1. Each reported renderer must show seccomp filter mode, additional filters and deeper PID namespace nesting relative to the browser. No raw process IDs, status data or page contents leave the guard; only aggregate booleans/count, after confirmed cleanup. Missing or contradictory observation refuses; no fallback. This is a point-in-time synthetic observation, not a complete process-tree enumeration, proof of seccomp policy quality, independent native sandbox certification or guarantee for other pages. No remote grant. Existing interactive behavior unchanged.

Initial VPS diagnostic on prior exact head decb41614696f601233d1eb448aec2b96d325a98 observed four renderers, zero capability sets, no-new-privileges, seccomp mode 2/filter count 1 versus browser mode 0/filter count 0, PID namespace depth 3 versus 1. Initial command-line enumeration found no renderer; CDP inventory correlated with kernel status provided usable evidence. Home Server candidate suite 496 discovered, 488 passed, eight compatible-browser opt-in skips. Focused three contract tests passed; actual diagnostic test uses existing `UCLI_BROWSER_INTERACT_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_browser_renderer_probe.py -v`. Exact revised VPS evidence tracked in PR. No new dependency or package installation. Independent security review, provenance, signing, MIPS and distributed authorization remain outstanding.

## Earlier sandbox draft reconciliation — developer profiles, pass 1

Reviewed draft PR #24 at 1b932be65d03844c91e26aa7a59d17df9ae08652. Its status/run, workspace, Python check/test, wheel check/build, export and lifecycle profiles overlap the current implementation but use a different input and execution contract. Preserve that draft; do not merge or replace its module wholesale. Reuse the current explicitly pinned inputs, ResourceGuard and verified publication instead of recursive workspace copying or arbitrary command dispatch. Existing current probe/run/workspace/export contracts remain unchanged; old command signatures were draft-only and are not claimed interchangeable. This pass implements two adapted profiles:

- `ucli sandbox monitor`: one-shot read-only aggregate state counts for current user-manager ucli-resource transient units. Fixed manager endpoint and command, three-second timeout, 64 KiB accepted report, max 128 rows, exact unit name pattern, duplicate/malformed rows refused. No unit names, descriptions, logs, repair or host-wide health claim. Idle means no matching units in this snapshot; failure count is not an audit of earlier service cleanup.
- `ucli sandbox python-check ROOT MANIFEST MANIFEST_SHA256`: compile-only syntax check in ResourceGuard with no import, execution or bytecode export of source. Private canonical owner-0700 root; independently pinned owner-0600 single-link UTF-8 manifest with exact schema v1 and files array, each entry name (simple .py basename) and sha256; 1–8 files, 128 KiB each/256 KiB aggregate. Load and validate all reviewed bytes before execution. Fixed Python compile worker receives only encoded source; no host directory mount. Return count and first rejected index, no code or exception text. No dependency resolution, execution, lint or compatibility guarantee. Reuse unchanged guard limits and cleanup. Example manifest: {"schema_version":1,"files":[{"name":"example.py","sha256":"ACTUAL_SOURCE_SHA256"}]}. No generic arbitrary-command compatibility alias or admission expansion.

Home Server 503 discovered, 495 passed, eight existing compatible-browser skips; focused 7/7 passed including actual manager observation, guarded compile of a deliberate runtime exception and nonexistent import without execution, syntax refusal, input drift and cleanup refusal. Phase 12 all six hosted checks passed. Exact VPS focused evidence tracked in PR. Reproduce `UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_sandbox_developer.py -v`. Wheel verification/build, test execution and old generic export semantics require separate reconciliation; no package install, dependency change, remote grant, release or production qualification.

## PackageGuard — bounded Python wheel development

Reconciles wheel inspection/build functionality from draft PR #24 exact 1b932be65d03844c91e26aa7a59d17df9ae08652 without importing its generic execution or recursive-copy interfaces. PyPA wheel format reference: https://packaging.python.org/en/latest/specifications/binary-distribution-format/. Deliberately narrow profile, not a general wheel validator or release/installation mechanism.

- `ucli sandbox wheel-check PATH EXPECTED_SHA256`: pin private single-link 0600 wheel bytes, check filename, flat pure-Python members, exact metadata, complete SHA-256 RECORD and sizes within ResourceGuard. No extraction/import/installation. Reject duplicate/unsafe paths, unsupported members, encryption, native code, .pth, signatures, dependency metadata, oversized entries or expansion. Accepted stored or deflated members, max 8 source files, 48 KiB source, 64 KiB expanded and less than 64 KiB archive. Narrow metadata contract may reject otherwise valid wheels.
- `ucli sandbox wheel-build ROOT MANIFEST MANIFEST_SHA256`: pinned private owner-0700 input root, exact schema v1 manifest {"schema_version":1,"name":"demo","version":"1.0.0","files":[{"name":"demo.py","sha256":"ACTUAL_SOURCE_SHA256"}]}; up to eight flat named Python source files, aggregate 48 KiB, normalized lowercase distribution and strict three-component version. Require matching main module; compile syntax only, no execution/import/build hooks or dependencies. Fixed ZIP storage, deterministic member order, timestamp and modes, generated METADATA/WHEEL/RECORD. Fresh guarded integrity check before digest-only receipt; no artifact published.
- `ucli sandbox wheel-export ROOT MANIFEST MANIFEST_SHA256 WHEEL_SHA256 OUTPUT`: reexecute build and guarded integrity check; compare independently reviewed expected wheel digest before creating new owner-private 0600 artifact in separate private directory. Exact wheel filename, no overwrite, no destination mount, existing publication readback and cleanup-uncertainty reporting. No automatic installation, distribution or release. Binary input reader opt-in retains all existing private file identity, ownership, size and digest checks; existing text input default remains UTF-8.

Home Server full suite 511 discovered, 503 passed, eight compatible-browser skips; focused 8/8 passed including deterministic repeat, real private export/check, changed source, wrong digest, no-overwrite and malformed/traversal/.pth/RECORD refusal. Prior Phase 13 all six required hosted checks passed. Reproduce `UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_package_guard.py -v`. Source archive integrity is not source safety, provenance, licensing, independent signing, build reproducibility on every host or vulnerability qualification. Existing reviewed nonsecret input requirement and execution gates unchanged. No generic package manager or new external dependency. Exact VPS and hosted results tracked in PR.

## Reviewed guarded unittest profile

`ucli sandbox python-test ROOT MANIFEST MANIFEST_SHA256` reconciles the earlier draft's unittest workflow with explicit digest-pinned inputs. Same private canonical root, individual source pins and limits as python-check (1–8 files, 128 KiB each, 256 KiB total), but the exact manifest schema v1 adds test_modules (unique selected test_*.py basenames from files) and expected_tests (integer 1–64). All source is compiled and copied into private ephemeral tmpfs before importing selected modules; no host source mount, arbitrary command or runner flags, ambient site hooks or installed dependencies. Fixed unittest loader/runner, no external directory discovery, expected count must match both discovery and executed count; failures, errors, skips, expected failures and unexpected successes refuse success. Suppress fixture output and return bounded aggregate counts only, after confirmed cleanup. This intentionally executes reviewed Python, unlike syntax-only python-check; results are not independent attestation against malicious or self-modifying tests. No new admission in AgentRunner or Grid. No source or dependency install, production, remote execution or release.

Home Server 515 discovered, 507 passed, eight existing browser-specific skips. Focused unittest 4/4 passed, including actual successful synthetic module/import, false assertion, skip, empty/mismatched discovery and syntax refusal; unchanged inputs and no raw output. PackageGuard intermediate exact candidate 2b081763b2e3f9d3ec91a040d8256fa6798789cf passed 8/8 focused on both authorized hosts (VPS 3.677s); full Home Server intermediate 503/511 passed, eight skips. Final exact VPS focused regressions recorded in PR. Reproduce `UCLI_RESOURCE_RUNTIME_TESTS=1 python3 -B -m unittest discover -s tests -p test_sandbox_unittest.py -v`. Generic arbitrary command/export contracts remain excluded; prior draft #24 preserved. No independent security or release qualification.

## Runtime qualification and interpreter startup hardening

No new execution command or admission grant. All SandboxLab Python entrypoints, fixed workers and ResourceGuard pre-exec admission now use Python isolated mode plus no-site initialization (-I -B -S), excluding automatic system site and .pth processing. This is intentional compatibility tightening: reviewed Python workflows requiring ambient site packages are not supported by this profile. Explicit guarded unittest retains its selected private source imports. The fixed isolation probe and ResourceGuard admission check interpreter flags and absence of site initialization before reviewed work. See https://docs.python.org/3.12/using/cmdline.html. No resource ceilings or cleanup requirements weakened.

Read-only engineering qualification utility: `/usr/bin/python3 -I -B -S tools/sandbox_runtime_evidence.py --profile core` (Debian-family non-root Linux); use `--profile system-browser` on the compatible system Chromium host. Retain output privately with umask 077. Fixed executable allowlist, resolved root-owned non-writable ancestry and executable checks, SHA-256/size and identity checks before and after reads, unambiguous owning package, installed version/architecture and scoped dpkg -V readback; includes Python minimal/stdlib packages and Chromium common for browser profile. Rehash and recheck ownership after package inspection to detect ordinary drift. No download, installation, external command input, package repair, signature verification, vulnerability qualification, full dependency closure or production authorization. Trusted local package database and root runtime remain assumptions; dpkg -V checks stored metadata and is not independent authenticated origin evidence (https://manpages.debian.org/trixie/dpkg/dpkg.1.en.html). Selected executable hashes do not cover every library, Python module, font or OS configuration, and the observation is not atomic. Existing browser tree pin and renderer observation remain distinct evidence. Do not publish private host reports or treat an observed hash as a trusted expected pin without independent review.

Baseline phase 14 exact e5081fa8c55bec2641fa3525cfc21d58ec89cd9d all six hosted checks passed. Initial startup hardening Home Server 507/515 passed, eight compatible-browser skips; evidence utility 4/4 contract tests and live core evidence 13 executables/7 packages passed. Baseline VPS direct package ownership and dpkg verification observed no differences for selected executables. Full exact candidate host/runtime tests and post-collection continuity recorded separately in PR. No install, release, remote grant or integration change. Full provenance, independent review/signing, dependency vulnerability assessment, MIPS and Plane write admission remain open.

## Bubblewrap security admission baseline

Current development execution requires a trusted root-owned non-setuid fixed /usr/bin/bwrap reporting a stable version at least 0.12.0. The upstream fix for CVE-2026-87766 is 0.12.0; see https://github.com/containers/bubblewrap/security/advisories/GHSA-pxhw-h44j-8pfx and https://security-tracker.debian.org/tracker/CVE-2026-87766. A conservative version floor is intentional; a distribution backport reporting a lower version is not automatically admitted. This floor is not proof that every newer build is safe or that its origin is authenticated. Reassess advisories and package provenance before approving a runtime. Do not bypass the gate or weaken host policy to enable execution.

The shared preflight checks root-owned non-writable ancestry, executable permissions/ownership and identity before/after a fixed bounded version query (clean environment, 3-second timeout, strict version output). Missing, old, prerelease, ambiguous, changed or failed version evidence refuses before sandbox arguments are dispatched. Both sandbox probe commands return runtime-version-refused and the minimum version when this check refuses; other existing execution profiles fail closed. Existing native crypto capability-listing commands share this gate and return unknown rather than a false negative when refused. Static plan/inventory reads remain available. Trusted root/runtime and non-atomic continuity assumptions remain; no general sandbox security claim. No host package installation or replacement is performed. Existing successful historical tests on older versions are historical evidence only, not current runtime admission.

Four new contract tests cover strict floor, malformed version, timeout, failed query, drift, untrusted binary and dispatch refusal. Home Server offline regression 523 discovered, 494 passed, 29 runtime-dependent skips; fixed version-only negative checks refused on the older runtime without running workloads. Prior phase all six hosted checks passed. Current exact compatible-host runtime and hosted results recorded in PR. Review the existing ADM qualification documentation for the same external runtime minimum before future fixture execution. All release, signing, independent review and applicable MIPS gates remain unchanged.
