"""Fixed synthetic native GPT rehearsal. No caller path or backend arguments."""
import hashlib
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid

from . import storage_lab as lab
from . import storage_plan as model
from . import storage_table as table

BACKEND = Path('/usr/sbin/sgdisk')
IMAGE_BYTES = 16 * 1024 * 1024
TYPE_GUID = '0FC63DAF-8483-4772-8E79-3D69D8477DE4'
PART_GUID = '00000000-0000-4000-8000-000000000001'
DISK_GUID = '00000000-0000-4000-8000-000000000002'
NAME = 'UCLI fixture'


def _backend():
    model.require(sys.platform.startswith('linux'), 'native image lab requires Linux')
    model.require(os.geteuid() != 0, 'native image lab requires non-root execution')
    try:
        info = BACKEND.lstat()
        model.require(stat.S_ISREG(info.st_mode) and info.st_uid == 0
                      and not info.st_mode & 0o022 and info.st_mode & 0o111
                      and not info.st_mode & (stat.S_ISUID | stat.S_ISGID),
                      'native backend is not a trusted system executable')
        for parent in BACKEND.parents:
            info = parent.lstat()
            model.require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                          and not info.st_mode & 0o022,
                          'native backend parent is not trusted')
    except OSError:
        raise ValueError('qualified native backend unavailable') from None
    return str(BACKEND)


def _regular(path, directory):
    info = path.lstat()
    model.require(path.parent == directory and stat.S_ISREG(info.st_mode)
                  and info.st_uid == os.geteuid() and info.st_nlink == 1
                  and info.st_size == IMAGE_BYTES and not info.st_mode & 0o077,
                  'synthetic image identity or scope invalid')
    return info.st_dev, info.st_ino


def _run(backend, directory, path, options):
    identity = _regular(path, directory)
    try:
        result = subprocess.run([backend, *options, str(path)], cwd=directory,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=15, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/bin', 'LC_ALL': 'C',
                                     'HOME': str(directory)})
    except (OSError, subprocess.SubprocessError):
        raise ValueError('synthetic native backend execution failed') from None
    model.require(result.returncode == 0, 'synthetic native backend refused operation')
    model.require(identity == _regular(path, directory), 'synthetic image was replaced')


def _new_options(end):
    return ['--new=1:2048:'+str(end-1), '--typecode=1:'+TYPE_GUID,
            '--partition-guid=1:'+PART_GUID, '--change-name=1:'+NAME]


def _entry_digest(end):
    # Independently construct the expected standard 128-byte GPT entry.
    raw = bytearray(128)
    raw[:16] = uuid.UUID(TYPE_GUID).bytes_le
    raw[16:32] = uuid.UUID(PART_GUID).bytes_le
    struct.pack_into('<QQQ', raw, 32, 2048, end-1, 0)
    name = NAME.encode('utf-16le')
    raw[56:56+len(name)] = name
    return hashlib.sha256(raw).hexdigest()


def _hash(path, start=0, end=IMAGE_BYTES):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        stream.seek(start)
        remaining = end-start
        while remaining:
            chunk = stream.read(min(65536, remaining))
            model.require(bool(chunk), 'short synthetic image read')
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


def _scenario(backend, directory):
    before = directory/'baseline.img'
    with before.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(IMAGE_BYTES)
        stream.seek(2048*512)
        stream.write(b'UCLI synthetic payload\n'*128)
    _run(backend, directory, before, ['--clear', '--disk-guid='+DISK_GUID])
    initial = table.audit(before, '512')
    start = initial['geometry']['usable_start']*512
    end = initial['geometry']['usable_end']*512
    original = _hash(before)
    payload = _hash(before, start, end)
    reports = []
    cases = [
        ('create', 4096, _new_options(4096)),
        ('grow', 6144, ['--delete=1', *_new_options(6144)]),
        ('shrink', 4096, ['--delete=1', *_new_options(4096)]),
        ('delete', None, ['--delete=1']),
    ]
    current = before
    for label, stop, options in cases:
        operation = 'resize' if label in ('grow', 'shrink') else label
        request = dict(operation=operation, id='partition-1',
                       start=None if stop is None else 2048, end=stop,
                       created_entry_sha256=_entry_digest(stop) if label == 'create' else None)
        old = table._observe(current, '512', details=True)
        expected = lab._plan(old, request)['plan_sha256']
        unchanged = _hash(current)
        after = directory/(label+'.img')
        with after.open('xb') as stream:
            os.fchmod(stream.fileno(), 0o600)
            with current.open('rb') as source:
                shutil.copyfileobj(source, stream, 65536)
        _run(backend, directory, after, options)
        _run(backend, directory, after, ['--verify'])
        comparison = lab._compare(old, table._observe(after, '512', details=True),
                                  request, expected)
        checks = dict(metadata_matches=comparison['ok'],
                      previous_image_unchanged=_hash(current) == unchanged,
                      usable_region_bytes_unchanged=_hash(after, start, end) == payload)
        model.require(all(checks.values()), 'synthetic native image rehearsal mismatch: '+label)
        reports.append(dict(operation=label, **checks))
        current = after
    model.require(_hash(before) == original, 'synthetic baseline changed')
    return reports


def native_selftest():
    backend = _backend()
    try:
        with tempfile.TemporaryDirectory(prefix='ucli-partitionlab-', dir='/tmp') as work:
            directory = Path(work)
            info = directory.lstat()
            model.require(info.st_uid == os.geteuid() and stat.S_ISDIR(info.st_mode)
                          and not info.st_mode & 0o077, 'private synthetic workspace required')
            model.require(shutil.disk_usage(directory).free >= 6 * IMAGE_BYTES,
                          'insufficient disposable workspace capacity')
            results = _scenario(backend, directory)
        model.require(not directory.exists(), 'synthetic workspace cleanup unconfirmed')
    except OSError:
        raise ValueError('synthetic workspace unavailable or cleanup unconfirmed') from None
    return model.envelope('native-gpt-image-selftest', ok=True, operations=results,
                          synthetic_only=True, workspace_cleaned=True,
                          image_bytes=IMAGE_BYTES, logical_sector_bytes=512,
                          caller_target_supported=False, disk_write_supported=False,
                          filesystem_resize_supported=False, production_authorized=False)
