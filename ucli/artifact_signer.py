"""Read which certificate an Android package says it is signed with.

Reads the APK signing block (v2 and v3). It does not prove that a signature is
valid: use the Android build tools for that. No file or network access.
"""
import hashlib
import struct

MAGIC = b"APK Sig Block 42"
V2, V3 = 0x7109871A, 0xF05368C0
END = b"PK\x05\x06"
LIMIT = 16


def _take(data, at=0):
    """Return one length-prefixed field and the position after it."""
    (size,) = struct.unpack_from("<I", data, at)
    end = at + 4 + size
    if end > len(data):
        raise ValueError("invalid package signing block")
    return data[at + 4:end], end


def _fields(data):
    at, result = 0, []
    while at < len(data):
        field, at = _take(data, at)
        result.append(field)
        if len(result) > LIMIT:
            raise ValueError("invalid package signing block")
    return result


def _block(data):
    """Return the ID and value pairs stored just before the ZIP directory."""
    at = data.rfind(END, max(0, len(data) - 65557))
    if at < 0 or at + 22 + struct.unpack_from("<H", data, at + 20)[0] != len(data):
        raise ValueError("unreadable Android package")
    (directory,) = struct.unpack_from("<I", data, at + 16)
    if directory < 32 or directory > at or data[directory - 16:directory] != MAGIC:
        return {}
    (size,) = struct.unpack_from("<Q", data, directory - 24)
    start = directory - size - 8
    if size < 24 or start < 0 or struct.unpack_from("<Q", data, start)[0] != size:
        raise ValueError("invalid package signing block")
    pairs, at, end = {}, start + 8, directory - 24
    while at < end:
        (length,) = struct.unpack_from("<Q", data, at)
        if length < 4 or at + 8 + length > end:
            raise ValueError("invalid package signing block")
        (number,) = struct.unpack_from("<I", data, at + 8)
        if number in pairs:
            raise ValueError("invalid package signing block")
        pairs[number] = data[at + 12:at + 8 + length]
        at += 8 + length
    return pairs


def signers(data):
    """Return the sorted SHA-256 of each signing certificate; empty when there is no v2 or v3 signature."""
    try:
        pairs = _block(data)
        found = set()
        for number in (V3, V2):
            if number not in pairs:
                continue
            sequence, end = _take(pairs[number])
            if end != len(pairs[number]):
                raise ValueError("invalid package signing block")
            for signer in _fields(sequence):
                signed, _ = _take(signer)
                _, at = _take(signed)
                certificates = _fields(_take(signed, at)[0])
                if not certificates or not certificates[0]:
                    raise ValueError("invalid package signing block")
                found.add(hashlib.sha256(certificates[0]).hexdigest())
            if not found:
                raise ValueError("invalid package signing block")
            # Android uses the newest scheme it finds, so older ones are not compared.
            break
        return tuple(sorted(found))
    except (struct.error, IndexError) as error:
        raise ValueError("invalid package signing block") from error
