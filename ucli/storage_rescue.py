"""DiskRescue: independent GPT copy evidence, fixed synthetic repair only."""
import hashlib
import shutil
from pathlib import Path
import os
import tempfile

from . import storage_table as table
from . import storage_plan as model
from . import storage_native_lab as native


def _copy(stream, raw, lba, total, sector):
    """Classify one canonical copy; unsupported is not synonymous with corrupt."""
    result = dict(header_valid=False, table_valid=False, geometry_valid=False,
                  valid=False, header_sha256=hashlib.sha256(raw).hexdigest())
    try:
        h = table._header(raw,lba,total,sector)
    except ValueError:
        return dict(result,status='invalid-or-unsupported-header'),None
    result['header_valid']=True
    first,last,guid,count,checksum,start,span=h
    padded=table._read(stream,start*sector,span*sector)
    result['entry_region_sha256']=hashlib.sha256(padded).hexdigest()
    entries=padded[:count*table.ENTRY_BYTES]
    if any(padded[len(entries):]) or table._crc(entries)!=checksum:
        return dict(result,status='invalid-entry-crc-or-padding'),None
    result['table_valid']=True
    try:
        geometry,_=table._entry_geometry(entries,count,first,last,total,sector)
    except ValueError:
        return dict(result,status='invalid-or-unsupported-entry-geometry'),None
    result.update(valid=True,geometry_valid=True,status='valid',
                  partition_count=len(geometry['partitions']))
    # Compare complete shared header semantics and raw table, not CRC alone.
    return result,(h[:5],padded)


def _inspect(stream,size,sector,*,details=False):
    model.require(sector in (512,4096) and size%sector==0
                  and 6<=size//sector and size<=model.MAX,'invalid image geometry')
    total=size//sector
    mbr=table._read(stream,0,sector)
    try:
        table._mbr(mbr,total)
        protective=True
    except ValueError:
        protective=False
    p,pdata=_copy(stream,table._read(stream,sector,sector),1,total,sector)
    b,bdata=_copy(stream,table._read(stream,(total-1)*sector,sector),total-1,total,sector)
    if p['valid'] and b['valid']:
        status='redundant-match' if pdata==bdata else 'conflicting-valid-copies'
    elif p['valid']:
        status='primary-only-valid'
    elif b['valid']:
        status='backup-only-valid'
    else:
        status='no-valid-copy'
    # Do not choose a source when the protective MBR fails or both copies
    # independently validate but disagree. The surviving copy is evidence,
    # not proof that it represents the intended/current partition table.
    source=None
    if protective and status in ('primary-only-valid','backup-only-valid'):
        source='primary' if p['valid'] else 'backup'
    return model.envelope('gpt-rescue-diagnosis',
                          ok=protective and status=='redundant-match',
                          status=status,protective_mbr_valid=protective,
                          protective_mbr_sha256=hashlib.sha256(mbr).hexdigest(),
                          primary=p,backup=b,surviving_copy=source,
                          image_bytes=size,logical_sector_bytes=sector,
                          intended_table_verified=False,whole_image_verified=False,
                          atomic_snapshot=False,repair_supported=False,
                          disk_write_supported=False)


def diagnose(path,sector_bytes):
    return table._observe(path,sector_bytes,inspector=_inspect)


def _scenario(backend,root):
    base=root/'baseline.img'
    with base.open('xb') as stream:
        os.fchmod(stream.fileno(),0o600)
        stream.truncate(native.IMAGE_BYTES)
        stream.seek(2048*512)
        stream.write(b'UCLI synthetic rescue payload\n'*128)
    native._run(backend,root,base,['--clear','--disk-guid='+native.DISK_GUID,
                                  *native._new_options(4096)])
    healthy=table.audit(base,'512')
    original=native._hash(base)
    _,(_,_,entries,_)=table._observe(base,'512',details=True)
    sector=512
    end=native.IMAGE_BYTES-sector
    span=(len(entries)+sector-1)//sector
    cases=(('primary-header',sector+56,'backup-only-valid'),
           ('backup-header',end+56,'primary-only-valid'),
           ('primary-entries',2*sector+56,'backup-only-valid'),
           ('backup-entries',end-span*sector+56,'primary-only-valid'))
    def copy(src,dst):
        with dst.open('xb') as out:
            os.fchmod(out.fileno(),0o600)
            with src.open('rb') as inp:
                shutil.copyfileobj(inp,out,65536)
    results=[]
    for name,offset,status in cases:
        damaged=root/(name+'.img')
        restored=root/(name+'-restored.img')
        copy(base,damaged)
        with damaged.open('r+b') as stream:
            stream.seek(offset)
            value=stream.read(1)
            stream.seek(offset)
            stream.write(bytes([value[0]^1]))
        before=native._hash(damaged)
        model.require(before!=original,'synthetic damage was not introduced')
        diagnosis=diagnose(damaged,'512')
        model.require(diagnosis['status']==status and diagnosis['surviving_copy']
                      and not diagnosis['ok'],'unexpected synthetic GPT diagnosis')
        copy(damaged,restored)
        # Existing trusted native backend on an exclusively created synthetic
        # regular image. This option rewrites GPT; verify exact original bytes
        # rather than trusting return code or the surviving CRC alone.
        native._run(backend,root,restored,['--move-second-header'])
        native._run(backend,root,restored,['--verify'])
        model.require(table.audit(restored,'512')==healthy
                      and native._hash(restored)==original
                      and native._hash(damaged)==before and native._hash(base)==original,
                      'synthetic recovery did not restore exact original image')
        results.append(dict(fault=name,diagnosis=status,exact_image_restored=True,
                            damaged_input_preserved=True,original_preserved=True))
        # Only delete the two synthetic files we just created, to keep the
        # scratch budget fixed. No user paths are accepted.
        damaged.unlink()
        restored.unlink()
    return results


def selftest():
    backend=native._backend()
    try:
        with tempfile.TemporaryDirectory(prefix='ucli-diskrescue-',dir='/tmp') as work:
            root=Path(work)
            info=root.lstat()
            model.require(info.st_uid==os.geteuid() and info.st_mode&0o777==0o700,
                          'private synthetic workspace required')
            model.require(shutil.disk_usage(root).free>=4*native.IMAGE_BYTES,
                          'insufficient disposable workspace capacity')
            results=_scenario(backend,root)
        model.require(not root.exists(),'synthetic workspace cleanup unconfirmed')
    except OSError:
        raise ValueError('synthetic recovery workspace unavailable') from None
    return model.envelope('gpt-rescue-selftest',ok=True,cases=results,
                          synthetic_only=True,workspace_cleaned=True,
                          caller_target_supported=False,disk_write_supported=False)
