"""CloneEngine: bounded regular-image content evidence and synthetic rehearsal."""
import hashlib
import hmac
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

from . import safeexec, safeexec_apply
from . import storage_plan as model

LIMIT = 256 * 1024 * 1024
CHUNK = 1024 * 1024
FIXTURE_BYTES = 4 * CHUNK + 512
FLAGS = dict(schema_version=1, kind='clone-image-manifest', advisory_only=True,
             execution_authorized=False, chunk_bytes=CHUNK,
             atomic_snapshot=False, disk_write_supported=False)


def _sha(value):
    model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                  'expected lowercase SHA-256')
    return value


def _scan(stream, size):
    stream.seek(0)
    whole = hashlib.sha256()
    chunks = []
    remaining = size
    while remaining:
        wanted = min(remaining, CHUNK)
        data = stream.read(wanted)
        model.require(len(data) == wanted, 'short image read')
        whole.update(data)
        chunks.append(hashlib.sha256(data).hexdigest())
        remaining -= wanted
    model.require(not stream.read(1), 'image grew during read')
    return dict(image_bytes=size, image_sha256=whole.hexdigest(), chunk_sha256=chunks)


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, info.st_uid, info.st_nlink)


def _observe(path):
    model.require(sys.platform.startswith('linux'), 'image evidence requires Linux')
    try:
        before = os.lstat(path)
        model.require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= LIMIT,
                      'image must be a nonempty bounded regular file')
        anchor = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            anchored = os.fstat(anchor)
            model.require(stat.S_ISREG(anchored.st_mode)
                          and _fingerprint(anchored)==_fingerprint(before),
                          'image identity changed')
            fd = os.open('/proc/self/fd/'+str(anchor),
                         os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd,'rb') as stream:
                model.require(_fingerprint(os.fstat(stream.fileno()))==_fingerprint(anchored),
                              'image identity changed')
                first = _scan(stream,before.st_size)
                model.require(first==_scan(stream,before.st_size),
                              'image bytes changed between observations')
                model.require(_fingerprint(os.fstat(stream.fileno()))==
                              _fingerprint(os.lstat(path))==_fingerprint(before),
                              'image identity or metadata changed')
                return first
        finally:
            os.close(anchor)
    except (OSError, RecursionError):
        raise ValueError('image evidence unavailable or changed') from None


def manifest(path):
    payload = dict(FLAGS, **_observe(path))
    return dict(payload, manifest_sha256=model.digest(payload))


def validate(record, expected_sha256):
    _sha(expected_sha256)
    model.fields(record,' '.join(FLAGS)+' image_bytes image_sha256 chunk_sha256 manifest_sha256')
    for key,value in FLAGS.items():
        model.require(type(record[key]) is type(value) and record[key]==value,
                      'unsupported image manifest envelope')
    size = model.uint(record['image_bytes'],1)
    model.require(size <= LIMIT, 'image manifest size exceeds bound')
    _sha(record['image_sha256'])
    chunks = record['chunk_sha256']
    model.require(type(chunks) is list and len(chunks)==(size+CHUNK-1)//CHUNK,
                  'invalid image chunk count')
    for value in chunks:
        _sha(value)
    _sha(record['manifest_sha256'])
    payload = {k:v for k,v in record.items() if k!='manifest_sha256'}
    model.require(hmac.compare_digest(model.digest(payload),record['manifest_sha256'])
                  and hmac.compare_digest(record['manifest_sha256'],expected_sha256),
                  'retained image manifest digest mismatch')
    return record


def verify_record(path, record, expected_sha256):
    baseline = validate(record,expected_sha256)
    current = _observe(path)
    a,b = baseline['chunk_sha256'],current['chunk_sha256']
    changed = [index for index in range(min(len(a),len(b))) if a[index]!=b[index]]
    size_match = baseline['image_bytes']==current['image_bytes']
    digest_match = hmac.compare_digest(baseline['image_sha256'],current['image_sha256'])
    ok = size_match and digest_match and a==b
    return model.envelope('clone-image-verification',ok=ok,size_matches=size_match,
                          content_sha256_matches=digest_match,
                          changed_chunk_indices=changed,
                          missing_tail_chunks=max(0,len(a)-len(b)),
                          extra_tail_chunks=max(0,len(b)-len(a)),
                          observed_image_bytes=current['image_bytes'],
                          chunk_bytes=CHUNK, manifest_sha256=expected_sha256,
                          provenance_verified=False, atomic_snapshot=False,
                          disk_write_supported=False)


def verify(path, manifest_path, expected_sha256):
    _sha(expected_sha256)
    return verify_record(path,model.read_record(manifest_path),expected_sha256)


def _scenario(root):
    source, destination, restored = (root/name for name in ('source.img','clone.img','restored.img'))
    with source.open('xb') as stream:
        os.fchmod(stream.fileno(),0o600)
        stream.truncate(FIXTURE_BYTES)
        stream.write(b'UCLI synthetic image\n')
        stream.seek(CHUNK+19)
        stream.write(b'nonzero chunk')
        stream.seek(FIXTURE_BYTES-17)
        stream.write(b'synthetic trailer')
    original = manifest(source)
    pin = original['manifest_sha256']
    # Reuse the existing reviewed-copy path solely on fixed synthetic files.
    # The separate SafeExec correction remains a protected admission dependency
    # for arbitrary data. Independently verify both endpoints after each copy.
    for start,end in ((source,destination),(destination,restored)):
        plan = safeexec.copy_plan(start,end)
        receipt = safeexec_apply.copy_reviewed(start,end,plan['plan_sha256'],apply=True)
        model.require(receipt['ok'] and receipt['published']
                      and receipt['durability_confirmed']
                      and receipt['destination_readback_confirmed'],
                      'synthetic reviewed copy not confirmed')
        for path in (start,end):
            model.require(verify_record(path,original,pin)['ok'],
                          'synthetic image copy verification failed')
    with restored.open('r+b') as stream:
        stream.seek(CHUNK+19)
        stream.write(b'X')
    altered = verify_record(restored,original,pin)
    model.require(not altered['ok'] and altered['changed_chunk_indices']==[1],
                  'synthetic corruption detection failed')
    model.require(verify_record(source,original,pin)['ok']
                  and verify_record(destination,original,pin)['ok'],
                  'synthetic baseline or clone changed')
    return dict(copy_verified=True, restored_copy_verified=True,
                injected_corruption_detected=True, changed_chunk_indices=[1],
                original_and_clone_preserved=True)


def selftest():
    model.require(sys.platform.startswith('linux'), 'synthetic clone rehearsal requires Linux')
    model.require(os.geteuid()!=0, 'synthetic clone rehearsal requires non-root')
    try:
        with tempfile.TemporaryDirectory(prefix='ucli-clone-',dir='/tmp') as work:
            root=Path(work)
            model.require(stat.S_IMODE(root.stat().st_mode)==0o700
                          and root.stat().st_uid==os.geteuid(),'private workspace required')
            model.require(shutil.disk_usage(root).free>=4*FIXTURE_BYTES,
                          'insufficient synthetic workspace capacity')
            result=_scenario(root)
        model.require(not root.exists(),'synthetic workspace cleanup unconfirmed')
    except OSError:
        raise ValueError('synthetic image workspace unavailable') from None
    return model.envelope('clone-image-selftest',ok=True,**result,
                          synthetic_only=True,workspace_cleaned=True,
                          image_bytes=FIXTURE_BYTES,caller_target_supported=False,
                          disk_write_supported=False)
