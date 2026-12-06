# UCLI capability registry v1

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
authorization. The ADM status, Documentor formats and wiki audit synthetic
status projection contracts are development-qualified, based on Mesh PRs
#149, #150 and #151 respectively. Wiki audit qualification is limited to
synthetic status/time projection of a fixed owner-controlled snapshot; local
argument names are not remote inputs. Module and core command surfaces are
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

The `authenticated-read` label identifies the explicit owner-local CI collector. It does not grant remote invocation, delegate provider authentication, or make the capability development-qualified. The offline evidence validator and collector retain `required-unqualified` until their respective scoped Mesh acceptance gates are satisfied.
