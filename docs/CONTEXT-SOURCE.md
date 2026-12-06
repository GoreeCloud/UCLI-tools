# Owner-local AI-OS context source (development)

This internal UCLI library reuses the existing pinned gc-services 0.3.10
headless subprocess boundary. It has no CLI leaf, new endpoint, credential
enrollment, Mesh exposure, provider call or automatic runtime registration.
The owner-side worker must supply a separately approved SHA-256 of the exact
private config plus explicit approval, never a pin derived from observed
drift. The config uses the existing headless schema; it binds the scoped DAV
root, absolute private context manifest and helper digest. The manifest is
separate from the 67-file wiki integrity baseline, and accepts exactly the
six root and two discovery record names in context_source.RECORDS. Do not
pass the scheduled monitor config to this component.

After config/manifest validation, version-check the pinned helper and issue
only fixed snapshot reads. Each returned file and metadata receipt is
validated before the next read. No link following, listings, writes, retry,
partial result or previous-success cache. The immutable mapping has a redacted representation but is private
in-process content; do not log, serialize to external systems or expose via
Mesh. An AI owner-side adapter may convert it to a private dict for the
separate AI context-admission component; verify exact cross-repository
contract and independent authorization before live use.

Bounds: Linux synchronous single-threaded worker; 8 KiB config/manifest and
metadata; 512 KiB per record, 2 MiB aggregate; 10 seconds per snapshot,
60-second aggregate deadline checked between calls, existing 5-second helper
version check. Reuses Helper.run with optional tighter child file size cap;
existing audit default unchanged. The output file is size-checked before
worker allocation. The helper may buffer network responses internally; the
file-size limit is not an address-space limit. Direct child timeout is not a
guarantee of descendant cancellation; qualify external process-group/cgroup
resource limits, cancellation, temporary-file cleanup, quiescent trusted
owner environment and actual helper provenance before live use. No atomic
server snapshot or adversarial filesystem guarantee. Do not claim live
MIPS or Mesh qualification. Any future Mesh integration may only project
explicitly scoped aggregate status, never private context or caller paths.

Synthetic tests use a disposable fictional helper, no credentials or network:
```sh
python3 -B -m unittest discover -s tests -p test_context_source.py -v
python3 -B -m unittest discover -s tests -q
```
No real config, approved manifest or private record is included.


## Owner-local worker resource qualification — 2026-12-06

Synthetic acceptance on the authorized Home Server Linux host, systemd
255.4, unified cgroup v2, exact UCLI source `d42b2f770f79ca341b31a83528d31ed336233a8f`
and AI context-admission source `1b806f739c207ce3122e95539d17f7ca2e5ffeab`.
The actual synthetic helper acquired eight fixed records and passed the
AI admission boundary inside a disposable systemd user service.
Seven independent lifecycle acceptance outcomes:

- Clean acquisition: result success, exit 0, peak 22,388,736 bytes.
- Drift: result exit-code, exit 1, no admitted context.
- Cancellation: helper and a child in its own session were confirmed in
  the service cgroup; both ceased executing after stopping the unit.
- Timeout: three-second fixture runtime, result timeout, both processes
  ceased executing; no automatic retry.
- Memory overload: a synthetic 160 MiB allocation exceeded the 128 MiB
  cgroup limit, result oom-kill, peak exactly 134,217,728 bytes.
- Recovery: fresh clean eight-record admission, result success, exit 0,
  peak 21,880,832 bytes.
- Cleanup: transient unit unloaded and private runtime directory removed.

Tested service properties: Type=exec, RuntimeMaxSec=70s (3s for timeout
fixture only), TimeoutStopSec=2s, MemoryMax=128M, MemorySwapMax=0,
CPUQuota=50%, TasksMax=16, NoNewPrivileges=yes, LimitCORE=0,
LimitFSIZE=2M, UMask=0077, KillMode=control-group, OOMPolicy=kill.
Use a unique private RuntimeDirectory (0700), RuntimeDirectoryPreserve=no,
TMPDIR directed to that directory, no desktop session variables, fixed
reviewed Python worker and private bounded aggregate stdout/stderr.
The qualification used RemainAfterExit=yes for terminal property
inspection, then stopped/unloaded the exact disposable unit. No
persistent unit or timer was installed. Private host evidence was
retained; no private paths, process IDs, context bytes or real config
are included here.

This is an observed synthetic worker qualification, not a packaged
launcher, production worker approval, fleet-wide isolation claim,
network sandbox, or real helper provenance qualification. The test
covers a session-detached descendant inside the cgroup, not a
privileged adversary able to migrate between cgroups. RuntimeDirectory
cleanup is not secure erasure. Before enabling a real acquisition,
independently bind authorization, exact source/config, approved context
manifest, helper provenance and network policy; verify the resource
profile on that host. Fail closed on missing limits, never fall back
to an unconstrained execution. No changes to the daily wiki monitor.


## Explicit bounded-helper profile (stacked development candidate)

The original acquire_context and scheduled headless wiki audit keep their
exact 0.3.10 profile unchanged. The new internal acquire_bounded_context
entry independently checks the same approved config/manifest pins and
requires exact helper version gc-services 0.3.11-dev. It passes
--max-bytes min(512 KiB, remaining 2 MiB aggregate) on every fixed
snapshot call, even when the child metadata output allowance is larger.
No auto-selection, downgrade, retries, CLI leaf, endpoint or new grant.
The separately approved config must bind the actual reviewed helper
digest; never adopt a digest from observed live state. The bounded profile
is development-only pending owner-source admission and real authorization.

Six synthetic subprocess tests verify exact argv/limits, shrinking budget,
fail-closed approval/pins, incompatible versions, drift/outage/oversize/
bad metadata and recovery. Local exact-source smoke:
`python3 -B tests/bounded_context_smoke.py ABSOLUTE_MESH_CHECKOUT ABSOLUTE_AI_CHECKOUT`
against clean Mesh PR #113 3d4bf3dc6ef200f6fa088685d2ec059d91d6cc21
(helper blob 5c308dfab4a274fc2e6f8e6129e3b103e034ee4f)
and AI PR #45 1b806f739c207ce3122e95539d17f7ca2e5ffeab.
Smoke uses a temporary wrapper which verifies exact helper source bytes,
substitutes a disposable loopback origin and fictional credential supplier,
then invokes the actual helper parser/transport. No live TLS, enrolled
credentials, real records or installation. Wrapper pin is synthetic, not
the installed helper digest. The fixture does not replace the earlier
protected-source review evidence, nor prove OS-enforced memory/network
isolation, hostile-filesystem safety, or true acquisition authorization.
No external unmerged checkout is added to hosted CI. Keep the ready
original context-source candidate unchanged; this profile is stacked on
it until protected admission and independent review. Preserve the live
monitor version/hash/config/baseline.
