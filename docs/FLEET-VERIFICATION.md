# UCLI fleet bundle admission (development preview)

Issue #18: first read-only admission gate for a **clean**, trusted, quiescent Linux AMD64
payload directory. The verifier is not an installer and does not execute any
payload code, inspect credentials, access the network, sign artifacts or grant access.

Create a separate approved manifest in private storage only after independently
reviewing exact source, build evidence, licensing, platform and dependencies.
Schema 1 wraps the existing regular-file SHA-256 manifest:

    {"schema_version":1,"kind":"ucli-fleet-bundle","platform":"linux-amd64",
     "source_commit":"<40 lowercase hex>","payload":<file manifest JSON>}

Generate the payload inventory with the existing file manifest command in a
private location outside the payload. Include SOURCE-COMMIT (exact lowercase
commit followed by LF), LICENSE, core package, Documentor package and the native
ADM binary. Inventory the entire payload, including all additional files.
The approval authority must separately provide the expected SHA-256 of the exact
approval JSON bytes; do not regenerate it from a drifted target or treat a
self-generated checksum as approval.

From independently trusted verifier source, never from the candidate bundle:

    python3 -B -m ucli fleet verify PAYLOAD APPROVAL_JSON APPROVED_SHA256

Exit 0 means exact manifest match, exit 1 means refusal or drift. JSON reports
aggregate counts only; no paths, content, digests or credentials are projected.
Missing, extra, changed, duplicate or invalid records are refused or flagged.
Existing manifest bounds: 10,000 entries, 256 MiB aggregate, 4 MiB JSON. Reject
links and special entries. Supported scope Linux AMD64 only. Does not verify
mode/ownership, executable architecture, signatures, dependency closure,
launchers, installed state, concurrent/hostile tree safety or actual module behavior.
Do not promote a successful check to deployment authorization. Stage and smoke
test separately; preserve known-good launcher and rollback. No automatic
updates or future-device authorization. Mesh integration required-unqualified;
no remotely callable command or production access.

## Transactional selection state (not a launcher switch)

Linux AMD64 only, in a separately created, canonical, owner-private workspace
(mode 0700). Pre-stage reviewed payloads under releases/COMMIT (each directory
owner-private, exact 40-character lowercase commit); retain independent approval
JSON outside the payload. No directory creation, payload copy, module execution,
network request, launcher change, enrollment or scheduler is performed by these
commands. The current launcher is NOT connected to selection.json.

    python3 -B -m ucli fleet selection WORKSPACE
    python3 -B -m ucli fleet select WORKSPACE COMMIT APPROVAL_JSON APPROVED_SHA256 absent
    python3 -B -m ucli fleet select WORKSPACE COMMIT APPROVAL_JSON APPROVED_SHA256 EXPECTED_STATE --apply
    python3 -B -m ucli fleet rollback WORKSPACE PREVIOUS_COMMIT PREVIOUS_APPROVAL PREVIOUS_APPROVED_SHA256 EXPECTED_STATE --apply

Use "absent" only for initial selection; for subsequent changes use the exact
state_sha256 from selection. Preview is default. Explicit --apply writes one
mode-0600 selection.json using same-directory atomic replace and file/directory
fsync. State holds selected and immediately previous slot/approval digest.
Cooperating writers lock the workspace directory; stale state and lock contention
are refused. Rollback verifies the exact retained previous reference and its
payload again. A failed replacement leaves the old state; a post-replacement
durability failure is uncertain and requires status readback, never blind retry.
Do not manually delete unexpected temporary files; investigate privately.
This is a single-host selection metadata transaction, not a distributed atomic
update, crash-proof filesystem guarantee, signed release or authorization.
Trusted quiescent workspace only; no hostile same-UID or noncooperating writer
guarantees. No launcher/runtime/permissions qualification or activation grant.
The state digest and source references are local operational metadata; never
publish automatically. All three commands require actual scoped Mesh
qualification; writes must not be remotely callable.

## Fixed-command activation and recovery qualification

Linux AMD64, trusted pre-reviewed private release slots only. Candidate source
must be independently trusted; never invoke the controller from the payload
being checked. Explicit catalog SHA-256 must come from separately reviewed
runtime evidence; it is not auto-generated from the candidate. Use a trusted
local Python runtime and retained dependencies. All payload entries must be
owner-private; native ADM must be executable. Existing active launchers are
not modified. Commands:

    python3 -B -m ucli fleet activate WORKSPACE COMMIT APPROVAL_JSON APPROVED_SHA256 EXPECTED_STATE CATALOG_SHA256 --apply
    python3 -B -m ucli fleet launch-check WORKSPACE APPROVAL_JSON EXPECTED_STATE CATALOG_SHA256
    python3 -B -m ucli fleet recover WORKSPACE PREVIOUS_COMMIT PREVIOUS_APPROVAL PREVIOUS_APPROVED_SHA256 EXPECTED_STATE PREVIOUS_CATALOG_SHA256 --apply

Without --apply activate/recover only preview verification and selection.
With --apply, five fixed smoke commands execute before committing metadata:
core version, Documentor version/formats, ADM version, and capability list.
Catalog hash must match independently supplied evidence. No arbitrary argv or
remote execution. launch-check independently verifies the selected payload and
executes the same fixed smoke commands; selection lock covers each operation.
Failure before commit retains prior selection; uncertain commit readback must
be reconciled before retry. No automatic rollback or production launcher switch.
Private temporary HOME, sanitized environment, isolated Python, 15-second
per-command timeout, 1 MiB per-file and zero core dump limits. Not a sandbox:
trusted code only; no network isolation, hostile descendant guarantee, runtime
provenance or signed release claim. No version-specific dependency acceptance
or live service access is inferred. Mesh remains required-unqualified.

## Independent managed launcher (development candidate)

Run the controller from independently reviewed source, not from its selected
release. It is a local executable entrypoint, deliberately not a remotely
callable capability or a command dispatched by the selected UCLI itself.

    python3 -I -B -c 'import sys,runpy;sys.path.insert(0,sys.argv.pop(1));runpy.run_module("ucli.managed_launcher",run_name="__main__")' TRUSTED_CONTROLLER WORKSPACE POLICY POLICY_SHA256 -- --version

The owner supplies a separately approved private JSON policy and its exact
SHA-256. Schema 3 contains only schema_version, runtime and releases. runtime
contains entrypoint (absolute sys.executable), sha256 (resolved interpreter
bytes), version (three integers), prefix (sys.prefix), import_tree and native_mappings (see below). releases maps up to 64
exact commit IDs to approval_sha256 and catalog_sha256. Keep approved manifest
files private at WORKSPACE/approvals/COMMIT.json, outside release slots.
Policy is device-specific; never copy credentials or runtime assumptions.
Neither selection metadata nor a payload-generated digest is authorization.
Pin policy in the independently trusted wrapper; no mutable default, no
automatic acceptance of main, no fallback. The existing protected installation
must remain recoverable until qualification and review. Runtime pin covers
interpreter bytes, entrypoint, Python version and prefix only, not its shared
libraries, stdlib or dependency closure; still requires separate review.

Every invocation verifies the selected release against the independent policy,
private modes, payload approval and five fixed executable health checks, then
reverifies bytes and permissions before literal argv exec. The cooperating
workspace lock remains open across exec for the duration of the CLI process;
a concurrent selection attempt fails closed. A local ordinary CLI failure is
returned unchanged and never triggers rollback. No shell evaluation, remote
entrypoint, privilege escalation, auto-recovery or scheduler. Normal CLI
inherits the invoking owner's environment and current directory; fixed probes
use disposable state. This is not a sandbox, hostile same-UID defense or
complete supply-chain attestation. The launcher does not change installed
launchers. Use trusted quiescent workspaces and independently qualified code.


## Runtime import-tree pin (policy schema 2)

Schema 2 supersedes schema 1; do not auto-migrate or reuse its digest. The
runtime object now includes import_tree: SHA-256, entry count, hashed bytes,
and ordered standard import paths. On qualified Debian-style Python layouts,
fingerprint stdlib, zip path, system/venv site-package roots and venv
pyvenv.cfg, including absent roots, file modes and owners, symlink identity and
approved regular target bytes. Reject unsafe modes, unexpected import paths,
external links, changed files/directories and bounded-budget overflow
(20,000 entries, 512 MiB). Symlink directories are not supported. The actual
controller root is excluded and must be independently pinned. Record candidate
evidence from independently trusted isolated runtime; no self-approval or
automatic re-baseline. Host OS/package updates and bytecode changes can cause
refusal; inspect and review a new policy before use. The check occurs after
Python startup and is not native ELF/shared library, dynamic loader,
transitive native dependency, hostile-host or complete runtime attestation.
No new package installation. No live launcher deployment.


## Fixed native mapping pin (policy schema 3)

Schema 3 requires native_mappings in the runtime object, superseding schema 2.
The fixed subprocess uses isolated Python, a minimal environment and fixed
stdlib imports (compression, hashing, TLS, SQLite, ctypes and decimal).
It inventories actual regular-file mappings from /proc/self/maps, including
interpreter, system loader, loaded shared libraries, standard extensions and
mapped locale data. Restrict to canonical root-owned non-group/world-writable
system paths, verify device/inode against mapping, bound map bytes (1 MiB),
256 files and existing runtime hash budget, hash exact bytes/mode/owner, then
check identities again. Unexpected or deleted mappings fail closed. No ldd of
untrusted files, no candidate imports, no package installation. The managed
launcher refuses LD_* and selected loader/import override environment variables.
This is an observed fixed-workload fingerprint after Python startup, not a
complete ELF dependency closure, package signature check, protection against
pre-start injection, or coverage of arbitrary optional modules loaded later.
Keep independent per-host approval, never automatically replace baseline.


## Independent controller bootstrap

Use tools/fleet_bootstrap.py only from an independently reviewed and pinned
path, invoked by the trusted absolute Python entrypoint with -I -B.
Controller root must be canonical and owner-private, containing only ucli/
and exact flat Python source files. Manifest schema 1 includes source_commit
and files mapping ucli/NAME.py to SHA-256; pin exact manifest digest externally.
No extra files, links, group/world access or hardlinked files; bounded 256
files, 64 KiB manifest and 8 MiB source. Verification precedes UCLI imports.
Bootstrap itself and runtime startup remain trust anchors; this is not a
signature or hostile same-UID/racing filesystem guarantee.

    PYTHON -I -B TRUSTED_BOOTSTRAP CONTROLLER MANIFEST MANIFEST_SHA256 WORKSPACE POLICY POLICY_SHA256 -- --version

No automatic policy creation, installation, network or remote authority.
Use a trusted quiescent workspace and separately accepted bootstrap bytes.


## Launcher migration rehearsal

`ucli fleet rehearse-switch WORKSPACE OLD_SHA NEW_SHA [--apply]` and
`ucli fleet rehearse-rollback WORKSPACE OLD_SHA NEW_SHA [--apply]`.
Only canonical private direct children of ~/.local/state named
ucli-launcher-rehearsal-* are allowed. Stage single-link mode-0700 copies
named ucli and ucli-managed-preview, with independent exact digests.
Preview by default. Switch creates a no-clobber durable ucli-last-good
copy, then atomically replaces only the fixture ucli; rollback checks the
exact retained copy and atomically restores it, retaining all copies.
No execution, installed bin changes, remote access, automatic retry or
permission changes. Existing backup is a reconciliation fence; inspect
after errors. Cooperating directory lock, bounded file sizes, fsync and
readback; not a hostile same-UID or physical power-loss guarantee.

## Independent default-launcher cutover transaction (development)

Owner-local Linux only. Review and pin script independently of managed UCLI.
Use system Python -I -B and an exact private plan directory named
~/.local/state/ucli-default-cutover-*. plan.json is 0600, directory 0700.
Schema 1 includes kind ucli-default-cutover, exact hostname, source_commit,
default_sha256, preview_sha256, catalog_sha256 and boolean fixture.
Require separate exact owner acceptance, not inferred by the digest.
Commands: python3 -I -B tools/fleet_default_cutover.py PLAN_DIR PLAN_SHA256
inspect|apply|rollback [--fixture]. Fixture mode targets only fixture-bin
inside plan directory; nonfixture targets fixed ~/.local/bin names. No
arbitrary paths or shell execution. Inspect before approval, verify trusted
source, runtime, functional smoke and catalog externally. Apply stores a
durable no-clobber last-good copy, atomically replaces only ucli, retains
preview, verifies bytes. Rollback uses exact saved copy independent of
managed runtime; no automatic rollback or retry; inspect after any uncertain
failure. After either transaction, externally test actual version, catalog,
module functions and runtime before acceptance. A repeated apply with backup
is refused. No credentials, network, scheduler, runtime changes or privileges.
Cooperative locks and quiescent owner-controlled filesystem only, not hostile
same-UID or physical power-loss assurance. No production authorization
inferred by this code or its plan hash.


### Runtime refusal classification (development)

Both managed launcher variants distinguish two fixed refusal codes:
`runtime-observation-refused` (the existing bounded fingerprint observer failed)
and `runtime-fingerprint-mismatch` (the observed runtime is unequal to the
independently approved policy). Both exit 1 and never print observed values,
paths, raw exceptions, digests or arguments. Other failures remain generic.
A system package update can change a valid fingerprint; these codes do not
establish the cause, verify package provenance or authorize a new baseline.
Keep the previous policy and known-good launcher; independently investigate
package provenance and exact runtime changes before preparing a separately
approved policy. Do not downgrade security updates, disable checks, repin
automatically or retry a refused execution via a less restrictive launcher.
The policy schema, digest checks, runtime equality, release verification,
signature checks, locking and fixed smoke gates remain unchanged. The new
codes are development-only until exact controller qualification and activation.
