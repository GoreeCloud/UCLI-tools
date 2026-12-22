"""Partition Atlas, PlanSeal and Storage Forecast: offline advisory models."""
import hashlib
import json
import os
import re
import stat
import sys

LIMIT = 256 * 1024
MAX = (1 << 63) - 1
MAX_ROWS = 128
TOKEN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z', re.ASCII)
SHA = re.compile(r'[0-9a-f]{64}\Z', re.ASCII)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(obj, names):
    require(type(obj) is dict and set(obj) == set(names.split()), 'unexpected or missing fields')


def uint(value, minimum=0):
    require(type(value) is int and minimum <= value <= MAX, 'invalid bounded integer')
    return value


def token(value):
    require(type(value) is str and TOKEN.fullmatch(value) is not None, 'invalid opaque ID')
    return value


def rows(value):
    require(type(value) is list and len(value) <= MAX_ROWS, 'invalid or oversized list')
    return value


def pairs(items):
    result = {}
    for key, value in items:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def reject_constant(_):
    raise ValueError('non-finite JSON number')


def digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(',', ':'),
                                     ensure_ascii=True, allow_nan=False).encode('ascii')).hexdigest()


def read_record(path):
    # Trusted, quiescent owner-local Linux directories only. No device reads.
    require(sys.platform.startswith('linux'), 'storage record loading requires Linux')
    try:
        before = os.lstat(path)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= LIMIT,
                'record must be a bounded regular file')
        def fingerprint(x):
            return (x.st_dev, x.st_ino, x.st_mode, x.st_size, x.st_mtime_ns, x.st_ctime_ns)
        # Anchor first without I/O; a raced-in block device or FIFO must not
        # be opened for reads even briefly. Trusted Linux procfs is required.
        anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            anchored = os.fstat(anchor)
            require(stat.S_ISREG(anchored.st_mode) and fingerprint(anchored) == fingerprint(before),
                    'record identity changed')
            fd = os.open('/proc/self/fd/'+str(anchor),
                         os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as stream:
                a = os.fstat(stream.fileno())
                require(fingerprint(a) == fingerprint(anchored), 'record identity changed')
                data = stream.read(LIMIT + 1)
                b = os.fstat(stream.fileno())
                c = os.lstat(path)
                require(len(data) <= LIMIT and len(data) == a.st_size and
                        fingerprint(before) == fingerprint(a) == fingerprint(b) == fingerprint(c),
                        'record changed or exceeded limit')
        finally:
            os.close(anchor)
        return json.loads(data.decode('utf-8'), object_pairs_hook=pairs,
                          parse_constant=reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
        raise ValueError('storage record unreadable, malformed or changed') from None


def envelope(kind, **values):
    return dict(schema_version=1, kind=kind, advisory_only=True,
                execution_authorized=False, **values)


def geometry(record):
    fields(record, 'schema_version disk_id sector_bytes total_sectors usable_start usable_end partitions')
    require(type(record['schema_version']) is int and record['schema_version'] == 1, 'unsupported schema')
    disk = token(record['disk_id'])
    sector = uint(record['sector_bytes'], 1)
    require(sector in (512, 4096), 'unsupported logical sector size')
    total = uint(record['total_sectors'], 1)
    start, end = uint(record['usable_start'], 1), uint(record['usable_end'], 1)
    require(start < end < total and total * sector <= MAX, 'invalid usable geometry')
    partitions = []
    seen = set()
    for part in rows(record['partitions']):
        fields(part, 'id start end')
        pid = token(part['id'])
        lo, hi = uint(part['start']), uint(part['end'])
        require(pid not in seen and start <= lo < hi <= end, 'duplicate ID or out-of-range partition')
        seen.add(pid)
        partitions.append(dict(id=pid, start=lo, end=hi))
    partitions.sort(key=lambda p: p['start'])
    cursor = start
    free = []
    for p in partitions:
        require(cursor <= p['start'], 'overlapping partitions')
        if cursor < p['start']:
            free.append(dict(start=cursor, end=p['start'], bytes=(p['start']-cursor)*sector))
        cursor = p['end']
    if cursor < end:
        free.append(dict(start=cursor, end=end, bytes=(end-cursor)*sector))
    normalized = dict(schema_version=1, disk_id=disk, sector_bytes=sector, total_sectors=total,
                      usable_start=start, usable_end=end, partitions=partitions)
    return normalized, free


def atlas(record):
    normalized, free = geometry(record)
    sector = normalized['sector_bytes']
    return envelope('partition-atlas', model_sha256=digest(normalized), geometry=normalized,
                    free_extents=free, free_bytes=sum(x['bytes'] for x in free),
                    largest_extent_bytes=max((x['bytes'] for x in free), default=0),
                    alignment_sectors=1048576//sector, geometry_source='caller-supplied-unverified')


def plan(record, request):
    baseline, _ = geometry(record)
    fields(request, 'operation id start end')
    op, pid = request['operation'], token(request['id'])
    require(type(op) is str and op in ('create', 'resize', 'delete'), 'unsupported operation')
    parts = [dict(p) for p in baseline['partitions']]
    existing = next((p for p in parts if p['id'] == pid), None)
    if op == 'delete':
        require(existing is not None and request['start'] is None and request['end'] is None,
                'delete requires existing ID and null geometry')
        parts.remove(existing)
        risk = 'destructive-delete'
    else:
        lo, hi = uint(request['start']), uint(request['end'])
        alignment = 1048576 // baseline['sector_bytes']
        if op == 'create':
            require(existing is None and lo % alignment == 0 and hi % alignment == 0,
                    'create requires new ID and MiB-aligned boundaries')
            risk = 'partition-create'
        else:
            require(existing is not None and lo == existing['start'] and hi != existing['end'],
                    'resize must preserve start and change end')
            require(hi % alignment == 0, 'new end must be MiB-aligned')
            parts.remove(existing)
            risk = 'destructive-shrink' if hi < existing['end'] else 'partition-grow'
        parts.append(dict(id=pid, start=lo, end=hi))
    projected, free = geometry(dict(baseline, partitions=parts))
    payload = envelope('partition-plan', baseline_sha256=digest(baseline), request=dict(request),
                       projected_geometry=projected, projected_free_extents=free, risk=risk,
                       prerequisites=['independent target identity and fresh topology verification',
                                      'verified recoverable backup and owner approval',
                                      'filesystem and mount-state compatibility verification'],
                       filesystem_resize_supported=False, disk_write_supported=False)
    return dict(payload, plan_sha256=digest(payload))


def recheck(record, request, expected_sha256):
    require(type(expected_sha256) is str and SHA.fullmatch(expected_sha256) is not None,
            'invalid expected SHA-256')
    result = plan(record, request)
    return envelope('partition-plan-recheck', ok=result['plan_sha256'] == expected_sha256,
                    observed_plan_sha256=result['plan_sha256'], disk_write_supported=False)


def forecast(record):
    fields(record, 'schema_version pools')
    require(type(record['schema_version']) is int and record['schema_version'] == 1, 'unsupported schema')
    output, seen = [], set()
    for pool in rows(record['pools']):
        fields(pool, 'id capacity_bytes used_bytes reserve_bytes growth_bytes staging_bytes')
        pid = token(pool['id'])
        require(pid not in seen, 'duplicate pool ID')
        seen.add(pid)
        capacity, used, reserve, growth, staging = (uint(pool[k]) for k in
            ('capacity_bytes','used_bytes','reserve_bytes','growth_bytes','staging_bytes'))
        require(capacity > 0 and used <= capacity and reserve <= capacity, 'invalid pool capacity')
        peak = used + growth + staging
        require(peak <= MAX and peak + reserve <= MAX, 'projected bytes exceed bound')
        available = capacity - peak - reserve
        output.append(dict(id=pid, capacity_bytes=capacity, projected_peak_bytes=peak,
                           headroom_after_reserve_bytes=available, deficit_bytes=max(0,-available),
                           fits=available >= 0))
    require(bool(output), 'at least one pool required')
    return envelope('storage-forecast', ok=all(p['fits'] for p in output),
                    pools=sorted(output,key=lambda p:p['id']),
                    assumptions=['distinct caller-verified backing pools',
                                 'growth and staging coexist at peak',
                                 'no compression, deduplication, quota or thin-provisioning inference'],
                    capacity_admission=False)


def inspect_file(path):
    return atlas(read_record(path))


def plan_file(path, request_path):
    return plan(read_record(path), read_record(request_path))


def recheck_file(path, request_path, expected_sha256):
    return recheck(read_record(path), read_record(request_path), expected_sha256)


def forecast_file(path):
    return forecast(read_record(path))
