"""StorageDrift: bounded, digest-bound kernel topology record comparisons."""
import hmac

from . import storage_inventory as inv
from . import storage_plan as model

FLAGS = dict(schema_version=1, kind='linux-block-topology', advisory_only=True,
             execution_authorized=False, source='linux-sysfs',
             consecutive_samples_match=True, atomic_snapshot=False,
             stable_identity_verified=False, usable_geometry_verified=False,
             disk_write_supported=False)
COMMON = 'kernel_name major minor size_bytes read_only kind logical_sector_bytes'
PART = ' parent partition_number start_bytes end_bytes_exclusive'


def _name(value):
    model.require(type(value) is str and inv.NAME.fullmatch(value) is not None,
                  'invalid kernel record name')
    return value


def _uint(value, limit=model.MAX):
    n = model.uint(value)
    model.require(n <= limit, 'kernel record integer exceeds bound')
    return n


def _sha(value):
    model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                  'expected lowercase SHA-256')
    return value


def validate(record):
    model.fields(record, ' '.join(FLAGS) + ' topology_sha256 devices')
    for key, value in FLAGS.items():
        model.require(type(record[key]) is type(value) and record[key] == value,
                      'unsupported topology evidence envelope')
    expected = _sha(record['topology_sha256'])
    rows = record['devices']
    model.require(type(rows) is list and len(rows) <= inv.MAX_DEVICES,
                  'invalid topology device count')
    by_name, numbers, indices = {}, set(), set()
    for row in rows:
        model.require(type(row) is dict and row.get('kind') in ('partition','whole-block-device'),
                      'invalid topology device kind')
        is_part = row['kind'] == 'partition'
        model.fields(row, COMMON + (PART if is_part else ''))
        name = _name(row['kernel_name'])
        dev = (_uint(row['major'], 9999999999), _uint(row['minor'], 9999999999))
        model.require(name not in by_name and dev not in numbers,
                      'duplicate kernel name or device number')
        numbers.add(dev)
        size, logical = _uint(row['size_bytes']), _uint(row['logical_sector_bytes'],65536)
        model.require(type(row['read_only']) is bool and logical >= 512
                      and logical & (logical-1) == 0 and size % logical == 0,
                      'invalid topology size, sector or read-only flag')
        if is_part:
            parent = _name(row['parent'])
            index = _uint(row['partition_number'], (1<<31)-1)
            start, end = _uint(row['start_bytes']), _uint(row['end_bytes_exclusive'])
            model.require(index > 0 and (parent,index) not in indices and size > 0
                          and start % logical == 0 and end == start + size,
                          'invalid partition extent or index')
            indices.add((parent,index))
        by_name[name] = row
    model.require(list(by_name) == sorted(by_name), 'noncanonical topology row order')
    for row in rows:
        if row['kind'] == 'partition':
            parent = by_name.get(row['parent'])
            model.require(parent is not None and parent['kind'] == 'whole-block-device'
                          and row['logical_sector_bytes'] == parent['logical_sector_bytes']
                          and row['end_bytes_exclusive'] <= parent['size_bytes'],
                          'partition inconsistent with parent')
    model.require(hmac.compare_digest(model.digest(rows), expected), 'topology digest mismatch')
    return by_name


def compare(baseline, current, expected_sha256):
    _sha(expected_sha256)
    old = validate(baseline)
    model.require(hmac.compare_digest(baseline['topology_sha256'], expected_sha256),
                  'retained baseline digest mismatch')
    new = validate(current)
    added, removed = sorted(new.keys()-old.keys()), sorted(old.keys()-new.keys())
    changes = []
    for name in sorted(old.keys() & new.keys()):
        # A kernel name is merely a correlation key, not hardware identity.
        a,b = old[name],new[name]
        fields = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
        if fields:
            changes.append(dict(kernel_name=name, changed_fields=fields,
                                device_number_changed=bool({'major','minor'} & set(fields))))
    match = not (added or removed or changes)
    return model.envelope('storage-topology-drift', ok=match,
                          baseline_topology_sha256=baseline['topology_sha256'],
                          current_topology_sha256=current['topology_sha256'],
                          added_kernel_names=added, removed_kernel_names=removed,
                          changed_records=changes,
                          unchanged_record_count=len(old.keys() & new.keys())-len(changes),
                          topology_matches=match, baseline_digest_matches=True,
                          record_origin_verified=False, same_host_verified=False,
                          persistent_identity_verified=False, atomic_snapshot=False,
                          disk_write_supported=False)


def compare_files(baseline_path, current_path, expected_sha256):
    _sha(expected_sha256)
    baseline = model.read_record(baseline_path)
    validate(baseline)
    model.require(hmac.compare_digest(baseline['topology_sha256'], expected_sha256),
                  'retained baseline digest mismatch')
    return compare(baseline, model.read_record(current_path), expected_sha256)


def live(baseline_path, expected_sha256):
    _sha(expected_sha256)
    baseline = model.read_record(baseline_path)
    validate(baseline)
    model.require(hmac.compare_digest(baseline['topology_sha256'], expected_sha256),
                  'retained baseline digest mismatch')
    return compare(baseline, inv.inventory(), expected_sha256)
