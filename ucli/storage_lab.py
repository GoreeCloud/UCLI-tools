"""PartitionLab: read-only, digest-bound comparison of two regular GPT images."""
import hashlib
import hmac
import re

from . import storage_plan as model
from . import storage_table as table

SLOT = re.compile(r'partition-([1-9][0-9]{0,3})\Z', re.ASCII)


def _sha(value):
    model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                  'expected lowercase SHA-256')
    return value


def _header_without_crc(raw):
    # Only CRC fields are permitted to change, not disk GUID, layout or bounds.
    return raw[:16] + raw[20:88] + raw[92:]


def _slot(request, raw):
    match = SLOT.fullmatch(request['id']) if type(request['id']) is str else None
    model.require(match is not None, 'image request requires an exact GPT slot ID')
    index = int(match.group(1)) - 1
    model.require(index < len(raw) // table.ENTRY_BYTES, 'GPT slot outside entry array')
    return index


def _plan(observation, request):
    result, (_, _, raw, _) = observation
    model.fields(request, 'operation id start end created_entry_sha256')
    index = _slot(request, raw)
    operation = request['operation']
    if operation == 'create':
        _sha(request['created_entry_sha256'])
    else:
        model.require(request['created_entry_sha256'] is None,
                      'non-create requests require null created-entry digest')
    projected = model.plan(result['geometry'], {k: request[k] for k in
                                               ('operation', 'id', 'start', 'end')})
    payload = model.envelope(
        'gpt-image-rehearsal-plan', baseline_metadata_sha256=result['metadata_sha256'],
        request=dict(request), projected_geometry=projected['projected_geometry'],
        risk=projected['risk'], target_slot=index + 1,
        filesystem_resize_supported=False, disk_write_supported=False)
    return dict(payload, plan_sha256=model.digest(payload))


def image_plan(path, sector_bytes, request_path):
    request = model.read_record(request_path)
    return _plan(table._observe(path, sector_bytes, details=True), request)


def _compare(before, after, request, expected_sha256):
    _sha(expected_sha256)
    planned = _plan(before, request)
    a, (mbr_a, front_a, entries_a, back_a) = before
    b, (mbr_b, front_b, entries_b, back_b) = after
    index = planned['target_slot'] - 1
    lo, hi = index * table.ENTRY_BYTES, (index + 1) * table.ENTRY_BYTES
    old, new = entries_a[lo:hi], entries_b[lo:hi]
    operation = request['operation']
    if operation == 'create':
        target_ok = hmac.compare_digest(hashlib.sha256(new).hexdigest(),
                                        request['created_entry_sha256'])
    elif operation == 'resize':
        # Preserve both GUIDs, flags, name and every non-geometry byte.
        target_ok = old[:32] == new[:32] and old[48:] == new[48:]
    else:
        target_ok = new == bytes(table.ENTRY_BYTES)
    checks = {
        'reviewed_plan_matches': hmac.compare_digest(planned['plan_sha256'], expected_sha256),
        'projected_geometry_matches': planned['projected_geometry'] == b['geometry'],
        'protective_mbr_unchanged': mbr_a == mbr_b,
        'header_fields_unchanged': (_header_without_crc(front_a) == _header_without_crc(front_b)
                                    and _header_without_crc(back_a) == _header_without_crc(back_b)),
        'other_entries_unchanged': (len(entries_a) == len(entries_b)
                                    and entries_a[:lo] == entries_b[:lo]
                                    and entries_a[hi:] == entries_b[hi:]),
        'target_entry_matches': target_ok,
        'metadata_changed': a['metadata_sha256'] != b['metadata_sha256'],
    }
    return model.envelope(
        'gpt-image-rehearsal', ok=all(checks.values()), checks=checks,
        observed_plan_sha256=planned['plan_sha256'],
        before_metadata_sha256=a['metadata_sha256'],
        after_metadata_sha256=b['metadata_sha256'],
        whole_image_verified=False, filesystem_payload_verified=False,
        stable_identity_verified=False, atomic_pair_snapshot=False,
        disk_write_supported=False)


def rehearse(before_path, after_path, sector_bytes, request_path, expected_sha256):
    _sha(expected_sha256)
    request = model.read_record(request_path)
    before = table._observe(before_path, sector_bytes, details=True)
    after = table._observe(after_path, sector_bytes, details=True)
    # A repeat is a bounded consistency observation, not an atomic pair snapshot.
    model.require(before == table._observe(before_path, sector_bytes, details=True)
                  and after == table._observe(after_path, sector_bytes, details=True),
                  'image pair changed during rehearsal')
    return _compare(before, after, request, expected_sha256)
