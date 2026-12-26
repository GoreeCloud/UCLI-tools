# Partition Atlas, PlanSeal and Storage Forecast (development)

**One command. Many capabilities.** UCLI owns general-purpose storage
inspection and planning. Server Tools StorageCore retains server-specific
capacity, performance and infrastructure operations. Reuse existing
MountGuard, SafeExec and ProofEngine where applicable. No new dependency.

## Local commands

| Command | Purpose |
| --- | --- |
| ucli storage image-audit PATH SECTOR_BYTES | TableInspector: audit GPT metadata on a regular image |
| ucli storage inventory | Linux sysfs block topology, two matching observations |
| ucli storage atlas PATH | Validate caller-supplied geometry and find free extents |
| ucli storage plan PATH REQUEST_PATH | Simulate create, delete or resize |
| ucli storage recheck PATH REQUEST_PATH EXPECTED_SHA256 | Compare an independently retained plan digest |
| ucli storage forecast PATH | Model peak capacity demand and protected reserve |

Run from reviewed source with python3 -B -m ucli storage COMMAND. Outputs
are JSON. Exit 0 means successful advisory computation, matching digest or
fitting forecast; exit 1 means refusal, mismatch or modeled deficit; exit
2 means command syntax error. No apply switch exists.

Inventory reads only fixed kernel sysfs attributes, never device nodes,
filesystems, serial numbers, UUIDs, labels or mountpoints. It limits the
block class to 512 entries and each attribute to 64 bytes; it rejects
inconsistent parent geometry and mismatching samples. Linux sysfs reports
size/start in 512-byte units even on 4K logical-sector devices.
Kernel names and major/minor numbers are ephemeral, not trusted persistent
identity. Virtual devices and partitions can share backing storage; do not
sum their sizes. The two samples are not atomic or proof against hotplug,
kernel stalls or a privileged hostile host. No GPT/MBR usable bounds,
filesystem size, mount state, RAID/LVM membership, free disk space or
mutability can be inferred. Keep topology output private.

## TableInspector: GPT image metadata audit

Use only a trusted quiescent regular image file, not a device node:

    python3 -B -m ucli storage image-audit PRIVATE_IMAGE.img 512

The initial Linux-only profile checks protective MBR, GPT 1.0 headers and
CRC32, canonical primary/backup table positions, 128-byte entries, 128-4096
slots (at most 128 populated), both table CRCs and exact table agreement.
Logical sectors must be specified explicitly as 512 or 4096 bytes.
It rejects overlapping extents, duplicate/zero partition GUIDs, bad bounds,
hybrid MBR, truncation and inconsistent copies. It does not support legacy
MBR, noncanonical layouts or repairing a damaged copy. This intentionally
strict subset can reject otherwise usable images. Source: [UEFI GPT disk
layout, chapter 5](https://uefi.org/specs/UEFI/2.10/05_GUID_Partition_Table_Format.html).

Linux O_PATH and trusted procfs anchor a regular inode before read access;
no device I/O or write operations. Two unbuffered bounded metadata reads
must agree, with file metadata and pathname identity unchanged. Use only
trusted local filesystems and parent directories; no hostile mount or
kernel qualification. No full-image hashing, filesystem payload reading,
persistent target identity, bootability, provenance, authorization or
recoverability guarantee. The returned metadata hash is not a digital
signature. Partition IDs are slot numbers; names and GUIDs are omitted.
Treat the returned geometry and digest as private advisory observations.
No automatic conversion into an executable partition operation.

## PartitionLab — exact GPT metadata rehearsal

    ucli storage image-plan PATH SECTOR_BYTES REQUEST_PATH
    ucli storage image-rehearse BEFORE_PATH AFTER_PATH SECTOR_BYTES REQUEST_PATH EXPECTED_SHA256

These commands only read pre-existing regular disk images in private local
workspaces. They never create, modify, mount, or attach images. Supply a
strict JSON request with operation, id, start, end and
created_entry_sha256. IDs refer to exact GPT slots (partition-1 etc.).
Bounds are half-open. For example, a reviewed resize request:

    {"operation":"resize","id":"partition-1","start":2048,"end":6144,"created_entry_sha256":null}

For creation, independently retain the SHA-256 of the exact reviewed
128-byte new GPT entry, including its type, unique GUID, attributes and
name; use that lowercase hex digest as created_entry_sha256. Do not derive
the expected digest from an untrusted result after execution. For resize
or delete this field must be null. Delete also requires null start/end.
The planner binds baseline GPT metadata, exact slot, request and projected
geometry in the plan digest. Independently retain this reviewed digest.

Rehearsal checks both valid GPT copies per image; it refuses stale plan
digests, geometry mismatch, changes to the protective MBR or header fields
other than CRCs, changes to unrelated entries, and unexpected target
metadata. Resize preserves all non-extent bytes; delete requires an
all-zero entry; create requires the reviewed entry digest. Multiple
observations are compared, but the pair is not atomic. Output contains no
raw GPT entries or GUIDs. An exit code of 0 verifies only this narrow
metadata comparison; 1 means failure or refusal. It does not establish
payload integrity, image ancestry, filesystem shrink safety, actual
persistent target identity, or execution authority. Do not mistake these
commands for a partition editor or actual mutation rehearsal backend.
Use approved native tooling separately only against disposable fixtures.

## PartitionLab — fixed native synthetic image self-test

    python3 -B -m ucli storage native-selftest

Linux non-root only; uses the existing root-owned system GPT fdisk executable
at /usr/sbin/sgdisk. No target path, backend selector, caller command, or
apply flag is accepted. The command creates a private temporary directory
under /tmp, checks at least 96 MiB available, and exclusively creates five
16 MiB regular images. The fixed sequence initializes GPT and creates, grows,
shrinks and deletes a single synthetic partition on successive copies.
Growth and shrink are native delete/recreate metadata operations preserving
the fixed GUID, type, name and attributes; no filesystem resize is attempted.
A separate GPT entry digest is constructed before creation. TableInspector
and PartitionLab verify the result, and SHA-256 checks establish that each
previous full image and the entire usable byte region remain unchanged.
Each native call has a 15-second timeout and fixed argv, sanitized environment
and suppressed output. Scratch files are removed on ordinary completion or
handled failure; abrupt process/host termination may leave private scratch.
No mounting, loop devices, sudo, user data or live disk writes. The backend
is an installed system dependency, not a sandbox; only run in a trusted
host environment. Package provenance, exact backend version and host
qualification must be independently verified. The initial observed backend
is GPT fdisk 1.0.10; the self-test is not a version pin or runtime attestation.
The synthetic profile is 512-byte logical sectors only. No persistent target
identity, payload filesystem validation or authorization for real operations.
Local-compute registry classification refers to the disposable, bounded
scratch-file effects; remote execution remains denied. CI can skip the
native integration test when the optional system backend is not installed;
explicit native host checks are required separately.

## PartitionGuard — boot-scoped target binding

    ucli storage guard-inspect ALIAS
    ucli storage guard-recheck ALIAS EXPECTED_SHA256

Linux owner-local diagnostic commands. ALIAS is a literal basename from
/dev/disk/by-id, not a path or partition alias. Resolve only a direct block
node and inspect its stat metadata; never open a device for I/O. Verify
whole-device kernel mapping, diskseq, boot identity, observed geometry and
immediate holder/slave dependencies. Read bounded current-namespace
mountinfo and system swap inventory. Two consecutive observations must
match. Raw aliases, boot identifiers and dependency names are not returned.
Keep the resulting boot-scoped hash private and independently retain it.
It is not a durable cross-boot hardware identity or a signature.

Recheck exits 1 for a changed binding or any observed usage blocker:
mounted family member, holder/slave link, systemwide active swap,
observed btrfs/ZFS/bcachefs, virtual device or read-only family member.
Swap and multi-device filesystem findings are deliberately conservative
systemwide blockers, not claims of attribution to the target. Exit 0 is
only a match with no listed blockers in these narrow observations; it
never authorizes a write. No other mount namespace inspection, raw
filesystem signatures, open-handle detection, exclusive reservation,
persistent identity verification or atomic observation. Mount counts do
not bind exact mount paths or topology. Same-count changes and transient
activity can escape detection. No claim of unused or safe-to-modify
media; use only trusted kernel, procfs, sysfs and udev configuration.
Devices lacking compatible aliases or diskseq are refused.

## StorageDrift — retained topology comparison

    ucli storage drift-compare BASELINE_PATH CURRENT_PATH EXPECTED_SHA256
    ucli storage drift-live BASELINE_PATH EXPECTED_SHA256

Retain the JSON emitted by storage inventory in a private trusted local
directory, and independently retain its topology_sha256 before making
changes. Compare another retained inventory or obtain a fresh local
inventory. Both inputs must have the exact v1 topology envelope,
canonical kernel-name order, valid row fields and bounds, unique device
numbers, consistent partition parent/extent relationships, and matching
internal SHA-256. The baseline must also match the independently retained
digest. Linux file loading uses the existing 256 KiB record limit and
regular-inode admission. The comparison supports at most 512 rows.

Output distinguishes added and removed kernel names and changed field
names for records correlated by kernel name; it flags major/minor changes
without claiming device replacement. Exit 0 means no recorded differences,
1 means differences or refusal, 2 syntax. No device payload reads,
automatic baseline persistence, changes, or remediation. A digest cannot
authenticate record provenance, host, boot, or persistent hardware identity;
same-name devices can be reused and identical observations can hide
intervening changes. Do not infer persistent device identity or capacity
aggregation from these records. Compare only caller-verified observations
from the intended host. Retain topology JSON and output privately.
PartitionGuard remains a separate boot-scoped identity/usage observation;
StorageDrift is not a substitute for it. No remote or production grant.

## FileSystemIQ — filesystem constraints on partition plans

    ucli storage filesystem-evidence PATH
    ucli storage filesystem-assess GEOMETRY_PATH REQUEST_PATH EVIDENCE_PATH EXPECTED_PLAN_SHA256 EXPECTED_EVIDENCE_SHA256

Strict caller-supplied evidence schema: schema_version (1), baseline_sha256
(from the reviewed partition plan), partition_id, filesystem_type
(ext4, xfs, btrfs, unknown), layout (direct-single-device, stacked,
multi-device, unknown), filesystem_bytes (positive byte count of actual
filesystem extent or null), mount_state (unmounted, mounted-rw,
mounted-ro, unknown), integrity_state (checked-clean, dirty, unknown).
The evidence command validates the record and returns its canonical hash;
retain both plan and evidence hashes independently. This does not verify
the asserted filesystem, target, clean state or provenance.

Assessment only covers existing-partition resize/delete, preserving start.
It checks old/new byte capacity and actual reported filesystem extent,
not used/free space or an estimated minimum. Unknown/stacked/multi-device
layouts, unknown/dirty integrity, mounted targets, inconsistent size and
deletion are blockers. For partition expansion, the filesystem may grow
only after underlying capacity expands. For shrink where the current
filesystem exceeds the projected partition, ext4 requires a separately
qualified offline shrink and Btrfs a separately qualified mounted shrink;
both require post-operation size evidence and a fresh reviewed plan.
XFS filesystem shrink is not qualified in this initial profile. If the
existing filesystem already fits, no filesystem resize is inferred,
including for XFS; that is not authorization to shrink the partition.
Ext4 growth requires separately qualified tooling; XFS and Btrfs growth
use a separate mounted-filesystem stage in this profile. Other features,
versions, journal/recovery states and platform specifics are unqualified.

Reference semantics: [resize2fs(8)](https://man7.org/linux/man-pages/man8/resize2fs.8.html),
[xfs_growfs(8)](https://man7.org/linux/man-pages/man8/xfs_growfs.8.html),
[Btrfs resize](https://btrfs.readthedocs.io/en/latest/Resize.html).
No commands to execute resize, format, mount or modify media. Exit 0 is
only absence of modeled blockers on caller-supplied assertions; 1 means
blockers or refusal, 2 syntax. No filesystem probe or minimum-size
validation is performed. No actual target admission, execution,
signature or remote grant. Retain records privately.

## PartitionGuard — NVMe EUI-format identity evidence

    ucli storage identity-inspect ALIAS
    ucli storage identity-recheck ALIAS EXPECTED_IDENTITY_SHA256 EXPECTED_GEOMETRY_SHA256

Narrow Linux profile: literal nvme-eui.<16 or 32 lowercase hex digits>
whole-namespace by-id alias, corroborated by the documented NVMe sysfs
wwid attribute. Zero/all-ones values, partitions, virtual paths, missing
NVMe WWID attributes, duplicate observed matching WWIDs, inconsistent
device-number mapping or disk generation are refused. No serial fallback.
The identifier pin excludes kernel name, device number, boot ID and
diskseq; a separate geometry pin binds whole-namespace byte size and
logical sector size. Both samples must agree on boot-scoped observations.
Recheck compares both independently retained pins; 0 means both match,
1 mismatch/refusal, 2 syntax. No device-node I/O, mount, persistent storage
or execution authority. Keep aliases and hashes private; hashes are
linkable identifiers, not anonymization or authentication.

This is a cross-boot-comparable identifier observation, not a verified
cross-boot or physical hardware identity. Firmware and virtual hardware
can spoof or duplicate identifiers; unobserved devices may share them.
Only the observed kernel WWID population is checked for ambiguity.
No cross-boot test on production hosts, hotplug test, trusted hardware
attestation, exclusive access, or multipath qualification. Geometry pin
does not bind partition tables or filesystem payload. Continue to use
fresh PartitionGuard usage and topology observations independently.
Reference: [Linux stable ABI](https://docs.kernel.org/admin-guide/abi-stable-files.html),
sysfs-nvme and sysfs-block. No remote grant.

## CloneEngine — image content manifests and synthetic recovery rehearsal

    ucli storage clone-manifest PATH
    ucli storage clone-verify PATH MANIFEST_PATH EXPECTED_SHA256
    ucli storage clone-selftest

Linux trusted owner-local regular files only. Nonempty image limit 256 MiB;
fixed ordered 1 MiB logical-byte chunks (including partial final chunk).
Manifest binds length, whole SHA-256 and per-chunk SHA-256 to its canonical
v1 digest. Independently retain the manifest digest and private JSON before
verification. The verifier checks strict schema, count and both internal
and externally retained digest before opening the image. Two complete reads
must agree, and the regular inode is anchored through O_PATH and trusted
procfs before I/O. Refuses symbolic links, special files, empty/oversized
images and observed changes. Exit 0 exact match, 1 mismatch/refusal, 2 syntax.
Reports zero-based differing common-chunk indices and missing/extra tail
chunk counts, not payload bytes. File content hashes are private linkable
evidence, not signatures or provenance. Sparse holes are read as logical
zeros; allocation layout, metadata and filesystem health are not verified.
No atomic snapshot or hostile concurrent writer guarantee.

The argument-free non-root synthetic rehearsal uses the existing SafeExec
reviewed-copy engine on three exclusively created private scratch image
names only. It verifies the original manifest after actual clone and
restoration, injects a synthetic single-byte corruption and checks its
chunk localization, and verifies source and clone preserved. Ordinary
completion/handled failure removes scratch. Abrupt termination may leave
private scratch. No caller-selected copy or restore target, block-device
I/O, mount, imaging of physical disks or backup automation. The separate
SafeExec post-publication source-readback correction (draft #76) remains
an admission dependency before arbitrary-data copy; this fixed rehearsal
independently verifies both endpoints after each copy and does not grant
arbitrary-data authority. No production or remote execution.

## DiskRescue — degraded GPT diagnosis and fixed recovery rehearsal

    ucli storage rescue-diagnose PATH SECTOR_BYTES
    ucli storage rescue-selftest

Read-only Linux diagnosis on trusted quiescent regular images, 512/4096
logical sector bytes. Independently validate primary and backup headers,
canonical entry array locations, header and entry CRCs, padding, GUIDs,
entry bounds and overlap, using the same narrow GPT profile as TableInspector.
Classify redundant-match, primary-only-valid, backup-only-valid,
conflicting-valid-copies or no-valid-copy. Invalid-or-unsupported is not
necessarily corruption. Check protective MBR separately. A surviving
copy is reported only when exactly one validates and protective MBR
validates. Never choose between two valid conflicting copies or claim
that the survivor represents the intended table. Exit 0 means both
copies match and protective MBR validates; 1 means degraded, conflict
or refusal, 2 syntax. Report status, bounded observed header/entry
region hashes and counts, not names, GUIDs or payload. An invalid
header prevents locating its array; unread bytes are not covered.
Two observations and regular-inode admission are not atomic or full
image verification. No caller-target repair or device-node I/O.

Fixed non-root native rehearsal uses existing trusted sgdisk backend
on exclusively created private 16 MiB regular images. Inject four
independent faults (primary/backup header and entry array), diagnose,
copy each degraded input, use native GPT rewrite only on the synthetic
copy, then verify strict healthy GPT and exact original whole-image
SHA-256. Original and damaged inputs remain unchanged; scratch removed
on ordinary completion or handled failure, abrupt exit may leave it.
No general recovery, physical disk, filesystem recovery, data carving,
or repair authorization. See [UEFI GPT specification](https://uefi.org/specs/UEFI/2.10_A/05_GUID_Partition_Table_Format.html)
and [sgdisk(8)](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html).

## RecoveryLab — backup assessment and synthetic recovery lifecycle

    ucli storage recovery-assess PATH SECTOR_BYTES MANIFEST_PATH EXPECTED_SHA256
    ucli storage recovery-selftest

Linux regular image only, up to 256 MiB, 512/4096 logical sectors. Validate
the retained CloneEngine manifest pin before image I/O. Observe full logical
bytes and GPT diagnosis through the same anchored inode; repeat the entire
composite observation. Exit 0 only when whole and chunk hashes, length,
healthy redundant GPT and protective MBR all match the modeled requirements.
Exit 1 mismatch/degradation/refusal, 2 syntax. Matching a manifest of a
degraded GPT image does not pass. Healthy GPT alone does not pass when
payload differs. The observation is not atomic, authenticates no provenance
and verifies neither filesystem health, separate failure domains nor the
recovery destination. No recovery or mutation authority.

Fixed non-root synthetic recovery uses the existing trusted native GPT
backend and SafeExec reviewed-copy engine on private 16 MiB files only.
Retain an original manifest, create and verify the backup, damage both GPT
headers and a payload byte in a separate copy, detect loss of both tables,
restore from the verified backup to a new synthetic file, and independently
verify exact original content and healthy GPT, including native verification.
Corrupt another backup copy's payload while preserving valid GPT; refuse
before copy planning and verify no proposed destination exists. Preserve
the source, backup and damaged inputs until ordinary scratch cleanup.
No arbitrary-target restoration, actual filesystem mount/repair, remote
execution, persistent backup service or disaster-recovery guarantee.
Separate SafeExec correction #76 remains an arbitrary-data admission
dependency. Abrupt exit may leave private synthetic scratch.

## StoragePulse — bounded block-layer I/O observations

    ucli storage pulse-sample ALIAS
    ucli storage pulse-compare BEFORE_PATH AFTER_PATH EXPECTED_BEFORE EXPECTED_AFTER
    ucli storage pulse-live BEFORE_PATH ALIAS EXPECTED_BEFORE

Linux whole-device by-id alias only; read the documented 17-field sysfs
block stat interface, no device-node I/O or generated benchmark load.
Corroborate device number, sysfs path, boot ID, disk generation and
geometry before and after the bounded (at most one second) observation.
Return private boot-scoped binding and canonical sample SHA-256; retain
both sample pins independently for offline comparison, or one for live.
Do not publish raw samples or linkable digests. Refuse different bindings,
changed geometry, malformed records, overlapping/reversed samples,
intervals outside 1 ms to 24 h, and any decreasing cumulative counter.
In-flight I/O is a gauge, not cumulative. No counter-wrap repair or
unobserved reset detection. Rate bounds use conservative floor/ceil
integer arithmetic and both observed CLOCK_BOOTTIME sample windows,
including suspend time; not instantaneous rates or latency guarantees.
Read/write/discard bytes use 512-byte accounting sectors even for 4 KiB
devices. No summation across stacked devices, SMART/NVMe health, filesystem
free space, physical failure prediction, device authentication, atomic
snapshot, persistence or mutation authority. Kernel accounting can be
approximate; hashes are not provenance. Exit 0 valid comparison or sample,
1 refusal, 2 syntax. Reference: Linux [block stat](https://docs.kernel.org/6.17/block/stat.html)
and [I/O statistics](https://docs.kernel.org/admin-guide/iostats.html).

## PoolEngine — block dependencies and nominal pool capacity

    ucli storage pool-topology
    ucli storage pool-assess TOPOLOGY_PATH REQUEST_PATH EXPECTED_SHA256

Linux fixed sysfs read-only graph: existing topology inventory plus
reciprocal holders/slaves links and partition-parent relationships,
bounded to 512 nodes and 1024 holder/slave pairs, and the 256 KiB JSON
record limit. Validate link targets,
canonical records, cycles and two matching observations. Expose MD level,
degraded and raid_disks attributes when available; missing attributes
remain null/unknown. Device-mapper is a generic layer, not proof of LVM
or knowledge of target tables. Partitions may lack a slaves directory.
No raw UUID, superblock, filesystem or device-node reads. Keep graphs
and their linkable hashes private.

Offline request exact v1 schema: schema_version, layout (linear, raid0,
raid1, raid5, raid6), members (1–32 observed names, layout-specific minimum),
reserve_bytes, required_bytes. Validate independently retained pool digest
before request access. Compute idealized nominal capacity before metadata
and alignment overhead: linear sum; RAID0 minimum member times count;
RAID1 minimum member; RAID5/6 minimum times count minus parity members.
Unequal RAID members, mixed logical sectors, shared observed backing
roots, existing block consumers (including whole-parent holders),
stacked/virtual or read-only members,
zero capacity and insufficient nominal capacity block assessment.
Ideal member-loss tolerance is a layout property, not a health or
availability guarantee. No RAID10, thin provisioning, LVM allocation,
physical independence, mounted-use checks, verified available capacity,
array recovery, creation or modification. Exit 0 absence of modeled
blockers, 1 blockers/refusal, 2 syntax. No execution or remote grant.
References: [Linux MD](https://docs.kernel.org/admin-guide/md.html),
[Linux holder/slave links](https://docs.kernel.org/5.4/filesystems/api-summary.html),
[lvmraid(7)](https://man7.org/linux/man-pages/man7/lvmraid.7.html).

## Offline model schema v1

Use invented identifiers in private, trusted, quiescent Linux directories.
The loader permits bounded regular JSON files (256 KiB) and rejects final
symlinks, FIFOs and other special entries, duplicate keys, malformed input,
and observed identity/metadata changes. O_PATH and trusted procfs anchor
regular inodes before opening them for reads. Parent-path races and blocking
network filesystems are outside qualification. IDs are opaque ASCII labels
of 1-64 characters. Integers are bounded to signed 63-bit positive range
and booleans are rejected. Each list admits at most 128 entries.

Geometry example: sector intervals are half-open, with caller-supplied
usable bounds. The inventory output is deliberately **not** an atlas input.

    {"schema_version":1,"disk_id":"fixture","sector_bytes":512,"total_sectors":65536,"usable_start":34,"usable_end":65503,"partitions":[{"id":"one","start":2048,"end":8192}]}

Request example:

    {"operation":"create","id":"two","start":8192,"end":16384}

Create requires new IDs and MiB-aligned boundaries; resize preserves the
start, changes the end and aligns the new end; delete requires existing ID
and null start/end. Overlaps and out-of-range extents are rejected. No
filesystem-resize inference. PlanSeal uses SHA-256 over canonical sorted-key
JSON; it binds the supplied model, request and projected state, not actual
device identity, approval, signature or provenance. Retain a reviewed
digest independently; matching is not execution authorization.

Forecast example:

    {"schema_version":1,"pools":[{"id":"fixture","capacity_bytes":100,"used_bytes":40,"reserve_bytes":10,"growth_bytes":20,"staging_bytes":30}]}

The calculation subtracts simultaneous growth, staging and protected reserve
from available capacity for each caller-verified distinct backing pool.
It does not aggregate physical capacity or infer quotas, thin provisioning,
compression, deduplication or actual storage admission.

## Qualification boundaries and next gates

Linux-only file and inventory commands; pure model tests also run on
Windows/macOS. Local owner only. UI: consistent JSON/help, no terminal
accessibility qualification yet. Mesh: static registry descriptors
required-unqualified, no operational remote contract. Identity: no
remote or destructive authorization. Wardveil: local denial tests only.
GoreeShield: minimize fields, no telemetry/persistence, no sharing by
default; private output still contains topology. Open Sync is not applicable
to this stateless slice (no cloud application state); future opt-in profiles
require reassessment. Not Anchor/Stable eligible.

Before actual writes: qualify stable target identity, partition-table
validation, mount/holder and filesystem compatibility checks, disposable
image rehearsal, independently verified recovery and owner-approved
execution. Use vetted native backends; never implement speculative live
writes. This development branch can be reverted as source only; it has no
disk mutations to restore.

Validation:

    python3 -B -m unittest discover -s tests -p 'test_storage*.py' -v
    python3 -B -m unittest discover -s tests -v
    python3 -B -m ucli capability show ucli.storage.inventory
