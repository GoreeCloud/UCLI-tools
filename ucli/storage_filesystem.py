"""FileSystemIQ: conservative, offline filesystem/partition compatibility."""
import hmac

from . import storage_plan as model

TYPES = ('ext4', 'xfs', 'btrfs', 'unknown')
LAYOUTS = ('direct-single-device', 'stacked', 'multi-device', 'unknown')
STATES = ('mounted-rw', 'mounted-ro', 'unmounted', 'unknown')
INTEGRITY = ('checked-clean', 'dirty', 'unknown')


def _sha(value):
    model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                  'expected lowercase SHA-256')
    return value


def validate(record):
    model.fields(record, 'schema_version baseline_sha256 partition_id filesystem_type '
                 'layout filesystem_bytes mount_state integrity_state')
    model.require(type(record['schema_version']) is int and record['schema_version'] == 1,
                  'unsupported filesystem evidence schema')
    _sha(record['baseline_sha256'])
    model.token(record['partition_id'])
    for key, values in (('filesystem_type', TYPES), ('layout', LAYOUTS),
                        ('mount_state', STATES), ('integrity_state', INTEGRITY)):
        model.require(type(record[key]) is str and record[key] in values,
                      'unsupported filesystem evidence value')
    size = record['filesystem_bytes']
    if size is not None:
        model.uint(size, 1)
    return dict(record)


def evidence(record):
    normalized = validate(record)
    return model.envelope('filesystem-evidence-pin', evidence_sha256=model.digest(normalized),
                          caller_supplied_unverified=True, filesystem_probe_performed=False,
                          disk_write_supported=False)


def evidence_file(path):
    return evidence(model.read_record(path))


def assess(geometry, request, record, expected_plan_sha256, expected_evidence_sha256):
    _sha(expected_plan_sha256)
    _sha(expected_evidence_sha256)
    planned = model.plan(geometry, request)
    model.require(hmac.compare_digest(planned['plan_sha256'], expected_plan_sha256),
                  'retained partition plan digest mismatch')
    fs = validate(record)
    model.require(hmac.compare_digest(model.digest(fs), expected_evidence_sha256),
                  'retained filesystem evidence digest mismatch')
    model.require(hmac.compare_digest(fs['baseline_sha256'], planned['baseline_sha256'])
                  and fs['partition_id'] == request['id'],
                  'filesystem evidence not bound to reviewed partition')
    model.require(request['operation'] in ('resize', 'delete'),
                  'filesystem assessment requires an existing partition')
    baseline, _ = model.geometry(geometry)
    old = next(p for p in baseline['partitions'] if p['id'] == request['id'])
    sector = baseline['sector_bytes']
    old_bytes = (old['end'] - old['start']) * sector
    new_bytes = 0 if request['operation'] == 'delete' else (request['end']-request['start'])*sector
    size = fs['filesystem_bytes']
    direction = 'delete' if not new_bytes else 'grow' if new_bytes > old_bytes else 'shrink'
    blockers = []
    conditions = ['fresh independent target and filesystem identity',
                  'independently verified recovery and owner approval',
                  'exclusive access and mount/holder compatibility',
                  'qualified native tools and exact filesystem feature checks']
    if fs['layout'] != 'direct-single-device':
        blockers.append('unsupported-or-unverified-storage-layout')
    if fs['filesystem_type'] == 'unknown':
        blockers.append('unsupported-or-unknown-filesystem')
    if size is None:
        blockers.append('filesystem-size-unavailable')
    elif size > old_bytes or size % sector:
        blockers.append('filesystem-size-inconsistent-with-partition')
    if fs['mount_state'] == 'unknown':
        blockers.append('mount-state-unknown')
    elif fs['mount_state'] != 'unmounted':
        # This is partition-plan admission advice, not a filesystem-only
        # online resize implementation. No live partition edits supported.
        blockers.append('partition-change-requires-unmounted-target')
    if fs['integrity_state'] != 'checked-clean':
        blockers.append('filesystem-integrity-unverified')
    fits = size is not None and size <= new_bytes
    sequence = []
    resize_required = direction == 'shrink' and size is not None and not fits
    if direction == 'delete':
        blockers.append('destructive-delete-not-admitted')
    elif direction == 'grow':
        sequence = ['review-partition-expansion-first', 'optional-filesystem-growth-after-expansion']
        if fs['filesystem_type'] in ('xfs','btrfs'):
            conditions.append('separate qualified mounted-filesystem growth stage')
        elif fs['filesystem_type'] == 'ext4':
            conditions.append('separate qualified ext4 growth stage')
    elif resize_required:
        if fs['filesystem_type'] == 'ext4':
            blockers.append('filesystem-shrink-required-before-partition-change')
            sequence = ['separate-offline-ext4-shrink-and-verify', 'reobserve-and-replan-partition']
        elif fs['filesystem_type'] == 'btrfs':
            blockers.append('filesystem-shrink-required-before-partition-change')
            sequence = ['separate-qualified-mounted-btrfs-shrink-and-verify',
                        'unmount-reobserve-and-replan-partition']
        else:
            blockers.append('filesystem-shrink-not-qualified')
        conditions.append('actual verified post-resize filesystem size; no minimum-size estimate accepted')
    elif direction == 'shrink' and fits:
        sequence = ['reverify-filesystem-extent-before-partition-shrink']
    return model.envelope('filesystem-compatibility-assessment',
                          ok=not blockers, observed_blockers=blockers,
                          plan_sha256=planned['plan_sha256'],
                          evidence_sha256=expected_evidence_sha256,
                          direction=direction, filesystem_type=fs['filesystem_type'],
                          old_partition_bytes=old_bytes, projected_partition_bytes=new_bytes,
                          filesystem_bytes=size, filesystem_fits_projected_partition=fits,
                          filesystem_shrink_required=resize_required,
                          advisory_sequence=sequence, prerequisites=conditions,
                          caller_supplied_unverified=True, filesystem_probe_performed=False,
                          minimum_filesystem_size_verified=False,
                          filesystem_resize_supported=False, disk_write_supported=False)


def assess_files(geometry_path, request_path, evidence_path,
                 expected_plan_sha256, expected_evidence_sha256):
    # Validate pins before opening any caller-selected file.
    _sha(expected_plan_sha256)
    _sha(expected_evidence_sha256)
    geometry = model.read_record(geometry_path)
    request = model.read_record(request_path)
    plan = model.plan(geometry, request)
    model.require(hmac.compare_digest(plan['plan_sha256'], expected_plan_sha256),
                  'retained partition plan digest mismatch')
    return assess(geometry, request, model.read_record(evidence_path),
                  expected_plan_sha256, expected_evidence_sha256)
