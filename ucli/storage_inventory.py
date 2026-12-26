"""Linux kernel block topology observations; no block-device or filesystem I/O."""
import os
from pathlib import Path
import re
import sys
from .storage_plan import MAX, envelope, digest, require

MAX_DEVICES = 512
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.!+-]{0,127}\Z', re.ASCII)
NUMBER = re.compile(r'[0-9]{1,19}\n?\Z', re.ASCII)
DEV = re.compile(r'([0-9]{1,10}):([0-9]{1,10})\n?\Z', re.ASCII)


def _text(path):
    # Fixed sysfs attributes only, not user-selected paths or device nodes.
    with path.open('rb') as stream:
        data = stream.read(65)
    require(len(data) <= 64, 'oversized kernel attribute')
    return data.decode('ascii')


def _number(path, maximum=MAX):
    value = _text(path)
    require(NUMBER.fullmatch(value) is not None, 'invalid kernel numeric attribute')
    number = int(value)
    require(number <= maximum, 'kernel numeric attribute exceeds bound')
    return number


def _collect(root, devices_root):
    paths = {}
    with os.scandir(root) as entries:
        for entry in entries:
            require(len(paths) < MAX_DEVICES, 'block topology exceeds device bound')
            require(NAME.fullmatch(entry.name) is not None, 'unsupported kernel block name')
            target = Path(entry.path).resolve(strict=True)
            require(target.is_relative_to(devices_root) and target.is_dir(),
                    'block topology outside trusted sysfs')
            require(target.name == entry.name, 'kernel block name mismatch')
            paths[entry.name] = target
    observed = {}
    numbers = set()
    for name, target in sorted(paths.items()):
        value = DEV.fullmatch(_text(target / 'dev'))
        require(value is not None, 'invalid kernel device number')
        major, minor = (int(x) for x in value.groups())
        require((major, minor) not in numbers, 'duplicate kernel device number')
        numbers.add((major, minor))
        # Linux sysfs size and start are always expressed in 512-byte units,
        # independently of the reported logical block size.
        size = _number(target / 'size', MAX // 512) * 512
        read_only = bool(_number(target / 'ro', 1))
        try:
            index = _number(target / 'partition', (1 << 31) - 1)
        except FileNotFoundError:
            index = None
        row = dict(kernel_name=name, major=major, minor=minor,
                   size_bytes=size, read_only=read_only)
        if index is None:
            logical = _number(target / 'queue' / 'logical_block_size', 65536)
            require(logical >= 512 and logical & (logical - 1) == 0
                    and size % logical == 0, 'unsupported or inconsistent logical block size')
            row.update(kind='whole-block-device', logical_sector_bytes=logical)
        else:
            parent = target.parent.name
            require(index > 0 and paths.get(parent) == target.parent,
                    'partition parent not observed')
            offset = _number(target / 'start', MAX // 512) * 512
            require(size > 0 and offset + size <= MAX, 'invalid partition extent')
            row.update(kind='partition', parent=parent, partition_number=index,
                       start_bytes=offset, end_bytes_exclusive=offset+size)
        observed[name] = row
    indices = set()
    for row in observed.values():
        if row['kind'] == 'partition':
            parent = observed[row['parent']]
            require(parent['kind'] == 'whole-block-device', 'invalid partition parent type')
            index = (row['parent'], row['partition_number'])
            require(index not in indices, 'duplicate parent partition number')
            indices.add(index)
            logical = parent['logical_sector_bytes']
            require(row['end_bytes_exclusive'] <= parent['size_bytes']
                    and row['start_bytes'] % logical == 0
                    and row['size_bytes'] % logical == 0, 'partition extent inconsistent with parent')
            row['logical_sector_bytes'] = logical
    return list(observed.values())


def _observe(root, devices_root):
    try:
        first = _collect(root, devices_root)
        second = _collect(root, devices_root)
    except (OSError, UnicodeError, RecursionError):
        raise ValueError('kernel topology unavailable or changed') from None
    require(first == second, 'kernel topology changed between observations')
    return envelope('linux-block-topology', source='linux-sysfs',
                    topology_sha256=digest(first), devices=first,
                    consecutive_samples_match=True, atomic_snapshot=False,
                    stable_identity_verified=False, usable_geometry_verified=False,
                    disk_write_supported=False)


def inventory():
    require(sys.platform.startswith('linux'), 'block topology requires Linux')
    return _observe(Path('/sys/class/block'), Path('/sys/devices'))
