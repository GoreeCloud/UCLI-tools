"""PartitionGuard: narrow local block-device identity and use observations."""
import hmac
import os
from pathlib import Path
import re
import stat
import sys

from . import storage_inventory as inv
from . import storage_plan as model

ALIAS = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:+-]{0,254}\Z', re.ASCII)
BOOT = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n?\Z', re.ASCII)
PROC_LIMIT = 2 * 1024 * 1024
MAX_MOUNTS = 8192


def _alias(value):
    model.require(type(value) is str and ALIAS.fullmatch(value) is not None,
                  'expected one literal by-id alias basename')
    return value


def _read_proc(path):
    with path.open('rb') as stream:
        data = stream.read(PROC_LIMIT + 1)
    model.require(len(data) <= PROC_LIMIT, 'kernel usage evidence exceeds bound')
    return data


def _mounts(data):
    rows = data.splitlines()
    model.require(0 < len(rows) <= MAX_MOUNTS, 'invalid mountinfo row count')
    result = []
    mount_ids = set()
    for row in rows:
        fields = row.split(b' ')
        model.require(len(fields) >= 10 and b'-' in fields[6:], 'invalid mountinfo record')
        split = fields.index(b'-', 6)
        model.require(len(fields) == split + 4, 'invalid mountinfo suffix')
        try:
            device = inv.DEV.fullmatch(fields[2].decode('ascii'))
            mount_id = inv.NUMBER.fullmatch(fields[0].decode('ascii'))
        except UnicodeError:
            raise ValueError('invalid mountinfo identity') from None
        model.require(device is not None and mount_id is not None, 'invalid mountinfo identity')
        ident = int(fields[0])
        model.require(ident > 0 and ident not in mount_ids, 'duplicate mount ID')
        mount_ids.add(ident)
        result.append((int(device[1]), int(device[2]), fields[split+1]))
    return result


def _swaps(data):
    rows = data.splitlines()
    model.require(bool(rows) and rows[0].split() == [b'Filename', b'Type', b'Size', b'Used', b'Priority'],
                  'invalid swap inventory')
    model.require(len(rows) <= MAX_MOUNTS, 'swap inventory exceeds bound')
    for row in rows[1:]:
        model.require(len(row.split()) == 5, 'invalid swap record')
    # File-backed swaps and stacked mappings cannot safely be attributed here.
    return len(rows) - 1


def _relations(path, names, partition=False):
    result = []
    for kind in ('holders', 'slaves'):
        # Linux partition kobjects expose holders but no slaves directory.
        if kind == 'slaves' and partition and not os.path.lexists(path / kind):
            result.append([])
            continue
        with os.scandir(path / kind) as entries:
            observed = []
            for entry in entries:
                model.require(len(observed) < inv.MAX_DEVICES and entry.name in names,
                              'unresolved block dependency')
                observed.append(entry.name)
        result.append(sorted(observed))
    return result


def _resolve(alias):
    path = Path('/dev/disk/by-id') / alias
    model.require(path.is_symlink(), 'by-id alias unavailable')
    target = path.resolve(strict=True)
    model.require(target.parent == Path('/dev') and inv.NAME.fullmatch(target.name) is not None,
                  'alias must resolve to a direct device node')
    info = target.lstat()
    model.require(stat.S_ISBLK(info.st_mode), 'alias does not resolve to a block device')
    return target.name, os.major(info.st_rdev), os.minor(info.st_rdev)


def _sample(alias):
    name, major, minor = _resolve(alias)
    root, devices = Path('/sys/class/block'), Path('/sys/devices')
    rows = inv._collect(root, devices)
    by_name = {row['kernel_name']: row for row in rows}
    target = by_name.get(name)
    model.require(target is not None and target['kind'] == 'whole-block-device'
                  and (target['major'], target['minor']) == (major, minor),
                  'alias does not identify an observed whole device')
    sys_path = (root / name).resolve(strict=True)
    model.require((Path('/sys/dev/block') / f'{major}:{minor}').resolve(strict=True) == sys_path,
                  'kernel block identity mismatch')
    seq = inv._number(sys_path / 'diskseq')
    model.require(seq > 0, 'kernel disk generation unavailable')
    boot = inv._text(Path('/proc/sys/kernel/random/boot_id'))
    model.require(BOOT.fullmatch(boot) is not None, 'kernel boot identity unavailable')
    family = [target] + [row for row in rows if row.get('parent') == name]
    numbers = {(row['major'], row['minor']) for row in family}
    relations = []
    for row in family:
        path = (root / row['kernel_name']).resolve(strict=True)
        model.require(path.is_relative_to(devices), 'unresolved dependency path')
        relations.append(_relations(path, by_name, row['kind'] == 'partition'))
    mount_rows = _mounts(_read_proc(Path('/proc/self/mountinfo')))
    # Some multi-device filesystems cannot be attributed by mountinfo dev_t.
    unresolved_fs = any(fs in (b'btrfs', b'zfs', b'bcachefs') for _, _, fs in mount_rows)
    swaps = _swaps(_read_proc(Path('/proc/swaps')))
    usage = {
        'observed_mounts': sum((a,b) in numbers for a,b,_ in mount_rows),
        'holder_links': sum(len(r[0]) for r in relations),
        'slave_links': sum(len(r[1]) for r in relations),
        'active_swaps_systemwide': swaps,
        'multi_device_filesystem_observed': unresolved_fs,
        'read_only_member': any(row['read_only'] for row in family),
        'virtual_device': sys_path.is_relative_to(devices / 'virtual'),
    }
    model.require(_resolve(alias) == (name, major, minor), 'device alias changed')
    # The boot ID and raw alias are never returned. This is private,
    # boot-scoped evidence; not a portable hardware identity or signature.
    return dict(binding_sha256=model.digest(dict(alias=alias, boot=boot.strip(),
                     diskseq=seq, family=family, relations=relations, usage=usage)),
                partition_count=len(family)-1, usage=usage)


def _observe(alias):
    _alias(alias)
    model.require(sys.platform.startswith('linux'), 'PartitionGuard requires Linux')
    try:
        a = _sample(alias)
        b = _sample(alias)
    except (OSError, UnicodeError, RecursionError):
        raise ValueError('device identity or usage evidence unavailable') from None
    model.require(a == b, 'device identity or usage changed between samples')
    return a


def _receipt(sample):
    blockers = [key for key, value in sample['usage'].items() if value]
    return model.envelope('partition-guard-observation', **sample,
                          observed_blockers=blockers, samples_match=True,
                          boot_scoped=True, atomic_snapshot=False,
                          other_mount_namespaces_checked=False,
                          open_device_handles_checked=False,
                          filesystem_compatibility_verified=False,
                          persistent_identity_verified=False,
                          disk_write_supported=False)


def inspect(alias):
    return _receipt(_observe(alias))


def recheck(alias, expected_sha256):
    model.require(type(expected_sha256) is str and model.SHA.fullmatch(expected_sha256) is not None,
                  'expected lowercase SHA-256')
    receipt = _receipt(_observe(alias))
    matched = hmac.compare_digest(receipt['binding_sha256'], expected_sha256)
    return dict(receipt, kind='partition-guard-recheck', binding_matches=matched,
                ok=matched and not receipt['observed_blockers'])
