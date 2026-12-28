# UCLI capability registry v1

Revision: 3 · Last edited: 2026-12-28T19:42:56+00:00

Development-only public metadata. The centralized inventory covers all top-level
core command leaves and the two separately scoped module entry points. Use:

    python3 -B -m ucli capability list
    python3 -B -m ucli capability show ucli.file.hash
    python3 -B -m ucli capability gaps

JSON schema version 1 returns owner, Mesh owner, UCLI version and a sorted array
of capability descriptors. IDs are stable, arguments are names (not supplied
values), risk and platform labels are descriptive, and module scopes are
limited to the specific verified contract. Unknown ID returns exit 1 without
echoing the input. Gaps lists missing development qualifications, not health or
a claim that no other work remains. Metadata is independent of installed state.

The inventory is deliberately not a tool-execution manifest. Every entry
requires Mesh integration; none grants remote execution or production
authorization. The ADM status, Documentor formats, wiki audit synthetic
status and credential naming synthetic status projection contracts are
development-qualified, based on Mesh PRs #149, #150, #151 and #152 respectively.
Crypto classification is also development-qualified **only for fixed synthetic status/time projection** via [Mesh PR #159](https://github.com/GoreeCloud/mesh/pull/159), protected merge 6fc2530b2a8420ab48e7ffcca88b2a23e6d579d7, all four post-merge workflows passed. The local purpose/algorithm arguments are not remote inputs. Native discovery, inventory and runtime remain required-unqualified.
Fleet selection is development-qualified solely for fixed synthetic selection
metadata and timestamp projection via [Mesh PR #158](https://github.com/GoreeCloud/mesh/pull/158), protected merge
300d9165624f6eaa921dcdb083c541b37a859829, all four post-merge workflows passed.
The contract pins protected UCLI 0d339df8ae9f7617443a73a918a9221034f9f4b7 and package tree
13498832f70b80254755571e15d16af48a481f1e. An `ok` projection means two
canonical distinct metadata references, not release, runtime, recovery or
service health. The local workspace argument is never a remote input.
All eight other fleet leaves remain required-unqualified; no live identity,
transport, update, recovery, production authorization or remote execution.
Credential naming is limited to fixed synthetic input and status/time projection;
local service, purpose and scope argument names are not remote inputs. Local wiki audit qualification is limited to synthetic status/time projection of
a fixed owner-controlled snapshot. The separate headless Drive wiki audit
is development-qualified solely for synthetic status/time projection via
[Mesh PR #153](https://github.com/GoreeCloud/mesh/pull/153), protected merge
6c9971ba39140975ff2ed4f0809c025ff793ad5a. Its smoke uses protected UCLI source
and a disposable synthetic helper. Local argument names, including config,
are not remote inputs; no live Drive access or production authorization. Module and core command surfaces are
not collectively qualified. Other core and discovery commands remain
required-unqualified until actual scoped Mesh checks pass. No arbitrary
command dispatch, credentials, filesystem paths, environment inspection,
network access, or automatic registration occurs.

When adding a command, add a reviewed descriptor and its actual scoped Mesh
contract. Tests enforce parser/registry coverage, argument-name alignment,
stable identifiers, explicit write classification, and closed discovery
behavior. A future Mesh consumer must pin the source and validate exact
schema, bounded output, deny-first policy, and outage/recovery. A public
catalog is never a grant to run a command.

ZIP metadata preflight is a local-read capability: `ucli.file.zip-audit`.
Its Mesh adapter is development-qualified only for fixed synthetic status/time
projection via [Mesh #161](https://github.com/GoreeCloud/mesh/pull/161).
See [the bounded contract and exact-source evidence](ZIP-AUDIT.md).
The local path is not a remote parameter; authorization and execution remain off.

The [first-party gap record review](CAPABILITY-GAP-REVIEW.md) is separate from
static Mesh qualification gaps: `ucli.capability.review-gaps` is owner-local and
read-only, with a development-qualified fixed synthetic status/time contract
via [Mesh PR #165](https://github.com/GoreeCloud/mesh/pull/165), protected merge
34a989e3e13ce8238a93faf69e9f20d90c6771de. All four post-merge workflows passed,
including the actual-source smoke pinned to UCLI 29ed1cd935a24b762be2092d37a79254e921ae23.
No private record, path or digest is a remote input; no provider access or production authorization.

`ucli.capability.review-references` is a separate local-read evidence review,
required-unqualified for Mesh. It accepts no remote inputs and grants no
provider or execution access. See [reference evidence review](REFERENCE-EVIDENCE-REVIEW.md).

## Static capability summary

`python3 -B -m ucli capability summary` reports schema-versioned counts of
registered descriptors, core leaves, separately scoped module entry points,
groups, risks, platforms, and Mesh states. It counts source metadata only:
no module execution, host inspection, provider access or production readiness
claim. Module internal leaves are excluded. Development qualification is limited to a fixed synthetic status/time projection
via Mesh PR #180, protected merge 92c26ea8d7ba55df5a89663d529f043efb8927da.
All four post-merge workflows passed. The contract pins UCLI source
95f48dbba218afc160a83461079e69ab0555e83a, not the latest dynamic registry.
No caller arguments, raw counts, installed-state inference or production grant.

`ucli.file.verify-hash` is a local-read, owner-local digest-evidence capability, Mesh-required-unqualified. See [ProofEngine](PROOFENGINE.md). No remote paths or digest arguments admitted.

SafeExec copy-plan and copy-recheck are owner-local advisory reads, Mesh-required-unqualified. See [SafeExec](SAFEEXEC.md); no mutation grant.

Universal Doctor system doctor is owner-local resource observation, Mesh-required-unqualified. See [Universal Doctor](UNIVERSAL-DOCTOR.md). No remote input or repair grant.

FlowEngine workflow review is owner-local, read-only and Mesh-required-unqualified. See [FlowEngine](FLOWENGINE.md). No stage execution or remote inputs.

Rewind recovery review is owner-local read-only and Mesh-required-unqualified. See [Rewind](REWIND.md). No restoration or remote input grant.

SafeExec copy-reviewed is Linux-only explicit-write, local private workspace, Mesh-required-unqualified; no remote execution. See [SafeExec](SAFEEXEC.md).

Mount-check is Linux-only local-read, owner-local mount observation, Mesh-required-unqualified. See [Mount admission](MOUNT-CHECK.md).

SafeExec copy-observe is Linux-only owner-local read-only interruption evidence, Mesh-required-unqualified; no repair or retry grant.

SafeExec copy-witness is an owner-local Linux read-only continuity evidence check against independently retained digests; Mesh-required-unqualified, no signing, repair, retry or remote authorization.

The local incident validator is required-unqualified; it does not expose
incident contents to Mesh. See [incident lifecycle](INCIDENT-LIFECYCLE.md).

The Dev Tools static metadata review leaf is required-unqualified for Mesh; it validates the reviewed provider envelope without executing or granting access. See [contract review](DEV-TOOLS-CONTRACT.md).
