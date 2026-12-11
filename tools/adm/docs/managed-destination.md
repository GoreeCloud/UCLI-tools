# Managed destination admission foundation (development only)

Tracks [UCLI issue #70](https://github.com/GoreeCloud/UCLI-tools/issues/70).

This change adds an internal Linux (non-Android) ADM helper, not a new CLI option or a download workflow. Existing commands are unchanged. It accepts a canonical mount path, private relative destination, and positive expected **current kernel mount instance ID**. The expected ID must be bound to independently qualified enrollment evidence by the eventual caller; it is not a persistent device identity or UUID. No automatic device discovery or authorization is provided here.

The helper opens directories component-by-component from `/` using no-follow directory descriptors, rejects ordinary directories in place of a mount and root-filesystem reuse, checks read-write/nosuid/nodev/noexec flags, and requires every relative destination directory to be owned by the effective user with mode 0700. Nested mounts are refused. It retains the destination descriptor and compares a fresh observation with its identity. Close the descriptor after the transaction. Observations may become stale; they do not defend against a malicious same-user process, prevent unmount, establish backup durability or authorize execution.

The capacity predicate computes a ceiling percentage reserve without unsigned multiplication overflow. It does not read capacity, reserve space, or coordinate writers. The eventual integration must account for all temporary segments, assembly and metadata and reuse ADM's cooperative budget; a caller must supply the policy reserve (20% where required).

## Qualification

Run `go test -run '^TestManaged' -v` in `tools/adm` on Linux. The tests exercise strict bounded mount-ID parsing, canonical path/component handling, mount/private-directory predicates, descriptor anchoring and permission/replacement detection, and reserve boundaries. The optional `/dev/shm` test skips if the synthetic mount lacks the required protection flags or cannot provide a private fixture. It performs no mount operations. A skip is not evidence of successful mounted admission. Use a separately qualified synthetic mount for full acceptance; never weaken mount protections for testing.

Next work: wire separately qualified mount observations to this helper; anchor **all** staging, resume, assembly, locking, cleanup and publication operations to held descriptors; check capacity and mount continuity throughout; test unmount/replacement, cancellation, publication, recovery and supported backends. Non-Linux and Android behavior must remain unchanged until explicitly supported. No production deployment, new network endpoint or managed storage write is introduced.
