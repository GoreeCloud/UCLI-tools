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
authorization. The ADM status, Documentor formats, local wiki audit, credential
naming and separate headless OpenCloud wiki audit contracts are
development-qualified, based on Mesh PRs #149, #150, #151, #152 and #153
respectively.
Credential naming is limited to fixed synthetic input and status/time projection;
local service, purpose and scope argument names are not remote inputs. Both
wiki qualifications are synthetic status/time projections only. Local wiki
audit uses a fixed owner-controlled synthetic snapshot; headless qualification
uses actual protected UCLI source with a disposable synthetic helper. Local
argument names, including config, are not remote inputs. Module and core command surfaces are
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
