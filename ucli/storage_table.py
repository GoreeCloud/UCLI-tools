"""Read-only GPT metadata audit of a trusted, quiescent regular image file."""
import hashlib
import os
import stat
import struct
import sys
import zlib

from .storage_plan import MAX, envelope, geometry, require

# Deliberately narrow initial GPT profile: standard revision 1.0,
# 128-byte entries, 128-4096 slots, canonical table positions.
HEADER = struct.Struct('<8sIIIIQQQQ16sQIII')
ENTRY_BYTES = 128
MAX_ENTRIES = 4096
ZERO_GUID = bytes(16)


def _read(stream, offset, length):
    stream.seek(offset)
    result = stream.read(length)
    require(len(result) == length, 'short image metadata read')
    return result


def _crc(data):
    return zlib.crc32(data) & 0xffffffff


def _header(raw, lba, total, sector):
    (signature, revision, size, checksum, reserved, current, other,
     first, last, guid, table_lba, count, entry_size, table_crc) = HEADER.unpack_from(raw)
    require(signature == b'EFI PART' and revision == 0x10000 and
            size == HEADER.size and reserved == 0, 'unsupported or invalid GPT header')
    require(not any(raw[size:]), 'nonzero GPT header padding')
    check = bytearray(raw[:size])
    check[16:20] = bytes(4)
    require(_crc(check) == checksum, 'GPT header CRC mismatch')
    require(current == lba and other == (total-1 if lba == 1 else 1) and
            guid != ZERO_GUID, 'invalid GPT header identity or location')
    require(128 <= count <= MAX_ENTRIES and entry_size == ENTRY_BYTES,
            'unsupported GPT entry profile')
    span = (count * entry_size + sector - 1) // sector
    require(table_lba == (2 if lba == 1 else total-1-span),
            'unsupported GPT table location')
    require(2+span <= first <= last < total-1-span,
            'invalid GPT usable bounds')
    return (first, last, guid, count, table_crc, table_lba, span)


def _mbr(raw, total):
    require(raw[510:512] == b'\x55\xaa', 'missing protective MBR signature')
    entries = [raw[446+i*16:462+i*16] for i in range(4)]
    protective = [entry for entry in entries if entry[4] == 0xee]
    require(len(protective) == 1 and all(not any(e) or e[4] == 0xee for e in entries),
            'hybrid or missing protective MBR')
    entry = protective[0]
    start, size = struct.unpack_from('<II', entry, 8)
    require(entry[0] == 0 and start == 1 and size == min(total-1, 0xffffffff),
            'invalid protective MBR extent')


def _entry_geometry(table, count, first, last, total, sector):
    entries, guids = [], set()
    for index in range(count):
        entry = table[index*ENTRY_BYTES:(index+1)*ENTRY_BYTES]
        if entry[:16] == ZERO_GUID:
            require(not any(entry), 'nonzero unused GPT entry')
            continue
        guid = entry[16:32]
        require(guid != ZERO_GUID and guid not in guids, 'duplicate or zero partition GUID')
        guids.add(guid)
        lo, hi = struct.unpack_from('<QQ', entry, 32)
        require(first <= lo <= hi <= last, 'GPT partition outside usable bounds')
        entries.append(dict(id='partition-'+str(index+1), start=lo, end=hi+1))
    # Reuse Atlas overlap and half-open geometry validation. Its narrower
    # populated partition limit is deliberately inherited.
    model, free = geometry(dict(schema_version=1, disk_id='image-observation',
                                sector_bytes=sector, total_sectors=total,
                                usable_start=first, usable_end=last+1, partitions=entries))
    return model, free


def _inspect(stream, size, sector, *, details=False):
    require(sector in (512, 4096) and size % sector == 0 and
            6 <= size // sector and size <= MAX, 'invalid image size or sector size')
    total = size // sector
    mbr = _read(stream, 0, sector)
    _mbr(mbr, total)
    front = _read(stream, sector, sector)
    back = _read(stream, (total-1)*sector, sector)
    primary = _header(front, 1, total, sector)
    backup = _header(back, total-1, total, sector)
    require(primary[:5] == backup[:5], 'primary and backup GPT headers disagree')
    first, last, _, count, checksum, table_lba, span = primary
    primary_raw = _read(stream, table_lba*sector, span*sector)
    backup_raw = _read(stream, backup[5]*sector, span*sector)
    n = count*ENTRY_BYTES
    require(not any(primary_raw[n:]) and not any(backup_raw[n:]),
            'nonzero GPT table padding')
    table = primary_raw[:n]
    require(_crc(table) == checksum and _crc(backup_raw[:n]) == checksum,
            'GPT table CRC mismatch')
    require(primary_raw == backup_raw, 'primary and backup GPT tables disagree')
    model, free = _entry_geometry(table, count, first, last, total, sector)
    # Hash only the observed metadata, not payload bytes; UUIDs and names
    # are not returned. A digest is not a signature or target admission.
    evidence = hashlib.sha256(mbr+front+primary_raw+backup_raw+back).hexdigest()
    result = envelope('gpt-image-audit', ok=True, metadata_sha256=evidence,
                    geometry=model, free_extents=free, image_bytes=size,
                    primary_backup_match=True, crc_verified=True,
                    whole_image_verified=False, stable_identity_verified=False,
                    disk_write_supported=False)
    if details:
        # Private, bounded metadata for PartitionLab; never CLI output.
        return result, (mbr, front, table, back)
    return result


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _observe(path, sector_bytes, *, details=False, inspector=None):
    if inspector is None:
        inspector = _inspect
    require(sys.platform.startswith('linux'), 'GPT image audit requires Linux')
    require(sector_bytes in ('512', '4096'), 'sector size must be 512 or 4096')
    sector = int(sector_bytes)
    try:
        before = os.lstat(path)
        require(stat.S_ISREG(before.st_mode) and before.st_size <= MAX,
                'GPT audit requires a regular image file')
        # O_PATH obtains a reference without opening the target for I/O.
        # Reopen only the verified regular inode via trusted Linux procfs.
        anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            anchored = os.fstat(anchor)
            require(stat.S_ISREG(anchored.st_mode) and
                    _fingerprint(anchored) == _fingerprint(before), 'image identity changed')
            fd = os.open('/proc/self/fd/'+str(anchor),
                         os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb', buffering=0) as stream:
                opened = os.fstat(stream.fileno())
                require(_fingerprint(opened) == _fingerprint(anchored), 'image identity changed')
                result = inspector(stream, opened.st_size, sector, details=details)
                require(result == inspector(stream, opened.st_size, sector, details=details),
                        'image metadata changed between observations')
                require(_fingerprint(before) == _fingerprint(os.fstat(stream.fileno())) ==
                        _fingerprint(os.lstat(path)), 'image identity or metadata changed')
                return result
        finally:
            os.close(anchor)
    except (OSError, struct.error, OverflowError, RecursionError):
        raise ValueError('image unreadable, malformed or changed') from None


def audit(path, sector_bytes):
    return _observe(path, sector_bytes)
