"""RecoveryLab: combined backup evidence and fixed synthetic recovery lifecycle."""
import os
from pathlib import Path
import shutil
import tempfile

from . import storage_clone as clone
from . import storage_native_lab as native
from . import storage_plan as model
from . import storage_rescue as rescue
from . import storage_table as table
from . import safeexec, safeexec_apply


def _inspect(stream,size,sector,*,details=False):
    model.require(0 < size <= clone.LIMIT,'backup exceeds bounded image profile')
    # Both observations use the same anchored regular inode. The enclosing
    # observer repeats the entire composite scan, not just metadata.
    return dict(content=clone._scan(stream,size),
                diagnosis=rescue._inspect(stream,size,sector))


def assess_record(path,sector_bytes,record,expected_sha256):
    baseline=clone.validate(record,expected_sha256)
    observed=table._observe(path,sector_bytes,inspector=_inspect)
    content=observed['content']
    diagnosis=observed['diagnosis']
    match=all(content[k]==baseline[k] for k in ('image_bytes','image_sha256','chunk_sha256'))
    return model.envelope('recovery-backup-assessment',
                          ok=match and diagnosis['ok'],
                          content_matches_manifest=match,
                          gpt_redundancy_healthy=diagnosis['ok'],
                          gpt_status=diagnosis['status'],
                          protective_mbr_valid=diagnosis['protective_mbr_valid'],
                          manifest_sha256=expected_sha256,
                          image_bytes=content['image_bytes'],
                          logical_sector_bytes=diagnosis['logical_sector_bytes'],
                          provenance_verified=False, filesystem_verified=False,
                          independent_failure_domain_verified=False,
                          recovery_destination_verified=False,
                          atomic_snapshot=False, restore_supported=False,
                          disk_write_supported=False)


def assess(path,sector_bytes,manifest_path,expected_sha256):
    clone._sha(expected_sha256)
    model.require(sector_bytes in ('512','4096'),'sector size must be 512 or 4096')
    return assess_record(path,sector_bytes,model.read_record(manifest_path),expected_sha256)


def _verified_copy(source,dest,baseline,pin):
    model.require(assess_record(source,'512',baseline,pin)['ok'],
                  'synthetic backup evidence refused before copy')
    plan=safeexec.copy_plan(source,dest)
    receipt=safeexec_apply.copy_reviewed(source,dest,plan['plan_sha256'],apply=True)
    model.require(all(receipt[k] for k in ('ok','published','durability_confirmed',
                                          'destination_readback_confirmed')),
                  'synthetic copy publication unconfirmed')
    model.require(assess_record(source,'512',baseline,pin)['ok']
                  and assess_record(dest,'512',baseline,pin)['ok'],
                  'synthetic copy endpoints did not match retained evidence')


def _flip(path,offset,root):
    native._regular(path,root)
    with path.open('r+b') as stream:
        stream.seek(offset)
        value=stream.read(1)
        model.require(len(value)==1,'synthetic fault location unavailable')
        stream.seek(offset)
        stream.write(bytes([value[0]^1]))
        stream.flush()
        os.fsync(stream.fileno())


def _scenario(backend,root):
    source,backup,damaged,restored,bad,refused=(root/name for name in
        ('source.img','backup.img','damaged.img','restored.img','bad.img','refused.img'))
    with source.open('xb') as stream:
        os.fchmod(stream.fileno(),0o600)
        stream.truncate(native.IMAGE_BYTES)
        stream.seek(2048*512)
        stream.write(b'UCLI RecoveryLab synthetic payload\n'*128)
    native._run(backend,root,source,['--clear','--disk-guid='+native.DISK_GUID,
                                    *native._new_options(4096)])
    baseline=clone.manifest(source)
    pin=baseline['manifest_sha256']
    _verified_copy(source,backup,baseline,pin)
    _verified_copy(source,damaged,baseline,pin)
    # Damage both GPT headers plus a byte inside the synthetic partition.
    for offset in (512+56,native.IMAGE_BYTES-512+56,2048*512+3):
        _flip(damaged,offset,root)
    damage=clone.manifest(damaged)
    diagnosis=rescue.diagnose(damaged,'512')
    model.require(diagnosis['status']=='no-valid-copy'
                  and not assess_record(damaged,'512',baseline,pin)['ok'],
                  'synthetic damage was not detected')
    # A surviving backup with healthy GPT and matching bytes is required,
    # rather than attempting to reconstruct a lost table from unverified data.
    _verified_copy(backup,restored,baseline,pin)
    native._run(backend,root,restored,['--verify'])
    model.require(assess_record(restored,'512',baseline,pin)['ok'],
                  'restored image evidence failed after native verification')
    _verified_copy(backup,bad,baseline,pin)
    _flip(bad,2048*512+3,root)
    bad_before=clone.manifest(bad)
    bad_check=assess_record(bad,'512',baseline,pin)
    model.require(bad_check['gpt_redundancy_healthy'] and not bad_check['content_matches_manifest']
                  and not bad_check['ok'],'synthetic corrupt backup not refused')
    try:
        _verified_copy(bad,refused,baseline,pin)
    except ValueError as error:
        model.require(str(error)=='synthetic backup evidence refused before copy',
                      'unexpected synthetic refusal')
    else:
        raise ValueError('corrupt synthetic backup was accepted')
    model.require(not os.path.lexists(refused)
                  and clone.manifest(bad)==bad_before
                  and clone.manifest(damaged)==damage
                  and assess_record(source,'512',baseline,pin)['ok']
                  and assess_record(backup,'512',baseline,pin)['ok'],
                  'synthetic evidence or destination changed')
    return dict(backup_verified=True,dual_header_and_payload_damage_detected=True,
                exact_restore_verified=True,corrupt_backup_refused=True,
                refused_destination_absent=True,original_backup_and_damaged_preserved=True)


def selftest():
    backend=native._backend()
    try:
        with tempfile.TemporaryDirectory(prefix='ucli-recoverylab-',dir='/tmp') as work:
            root=Path(work)
            info=root.lstat()
            model.require(info.st_uid==os.geteuid() and info.st_mode&0o777==0o700,
                          'private synthetic workspace required')
            model.require(shutil.disk_usage(root).free>=7*native.IMAGE_BYTES,
                          'insufficient disposable workspace capacity')
            result=_scenario(backend,root)
        model.require(not root.exists(),'synthetic recovery cleanup unconfirmed')
    except OSError:
        raise ValueError('synthetic recovery workspace unavailable') from None
    return model.envelope('recovery-lab-selftest',ok=True,**result,
                          image_bytes=native.IMAGE_BYTES,synthetic_only=True,
                          workspace_cleaned=True,caller_target_supported=False,
                          independent_failure_domain_verified=False,
                          filesystem_verified=False,disk_write_supported=False)
