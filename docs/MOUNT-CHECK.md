# Linux external storage admission snapshot (development candidate)

`ucli system mount-check MOUNT_PATH EXPECTED_UUID EXPORT_PATH`

Read-only owner-local check of an exact whole-filesystem block-backed Linux mount. Requires util-linux findmnt and lsblk, a separately verified expected UUID, canonical absolute paths, and an export strictly below the mount. Reports status booleans only; exits nonzero on refusal or failed checks. Requires rw, nodev, nosuid, noexec, distinct filesystem from /, same device for mount and export, and owner-only directory modes. No mount, network, process launch beyond two fixed read-only inspection utilities, secret access, or writes. No authorization or drive-health/backup assertion. A snapshot cannot prevent unmount, path replacement, or concurrent changes after observation; real writers must pin file descriptors, enforce scope and fail closed. Not an authorization boundary for clients using the same local identity. Encrypted transfer, scoped remote identity, persistent mounts, restore testing and actual Mesh connection remain separate gates. Capability registered as required-unqualified; no production or remote execution authorization.

Use synthetic fixtures for tests; never publish real filesystem IDs, host addresses or private paths.

Mount and export must also share the same Linux kernel mount instance ID, distinct from root, not just the same device number. Descriptor-relative no-follow directory observations and repeated identity/mode/owner/mount-ID checks refuse detected changes. This is read-only evidence, not a held writer lease or a guarantee against changes after return. Missing or malformed fdinfo refuses. No real drive enrollment or move performed.

Findmnt must return an exact single mount record with a positive numeric mount ID; duplicate JSON fields, unexpected shapes and missing or malformed IDs refuse. The record ID must equal the opened directory's kernel fdinfo mount ID before success; repeated record and descriptor observations remain required. This adds a read-only check, not a write lease or protection against later unmount.

Inspection subprocess stdout is collected under a 16 KiB streaming bound and a shared three-second monotonic read/exit deadline; stderr is discarded, stdin closed, and the direct owned process is terminated/reaped on refusal (bounded cleanup attempt). Excess, timeout, invalid UTF-8, nonzero exit and unconfirmed cleanup fail closed. This is not a general-purpose process-tree sandbox or a guarantee against an uninterruptible kernel operation.
