"""StoragePulse: bounded boot-scoped block-layer counter observations."""
import hmac
from pathlib import Path
import re
import sys
import time

from . import storage_guard as guard
from . import storage_inventory as inv
from . import storage_plan as model

KEYS = ('read_ios','read_merges','read_sectors','read_ms',
        'write_ios','write_merges','write_sectors','write_ms',
        'in_flight','io_ms','weighted_io_ms','discard_ios','discard_merges',
        'discard_sectors','discard_ms','flush_ios','flush_ms')
MAX_WINDOW_NS = 1_000_000_000
MIN_INTERVAL_NS = 1_000_000
MAX_INTERVAL_NS = 86_400_000_000_000
FLAGS = dict(schema_version=1, kind='storage-pulse-sample', advisory_only=True,
             execution_authorized=False, source='linux-sysfs-block-stat',
             boot_scoped=True, atomic_snapshot=False, disk_write_supported=False)
STAT_NUMBER = re.compile(rb'[0-9]{1,19}\Z')


def _sha(value):
    model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                  'expected lowercase SHA-256')
    return value


def _parse(data):
    model.require(type(data) is bytes and len(data)<=1024
                  and data.count(b'\n')<=1 and b'\n' not in data.rstrip(b'\n'),
                  'invalid bounded block statistics')
    fields = data.split()
    model.require(len(fields)==len(KEYS)
                  and all(STAT_NUMBER.fullmatch(v) for v in fields),
                  'unsupported block statistics profile')
    return {k:model.uint(int(v)) for k,v in zip(KEYS,fields)}


def _binding(alias):
    name,major,minor=guard._resolve(alias)
    root,devices=Path('/sys/class/block'),Path('/sys/devices')
    path=(root/name).resolve(strict=True)
    model.require(path.is_relative_to(devices) and path.name==name
                  and path.is_dir() and not (path/'partition').exists(),
                  'whole block device required')
    device=inv.DEV.fullmatch(inv._text(path/'dev'))
    model.require((Path('/sys/dev/block')/f'{major}:{minor}').resolve(strict=True)==path
                  and device is not None and tuple(map(int,device.groups()))==(major,minor),
                  'kernel device mapping changed')
    seq=inv._number(path/'diskseq')
    boot=inv._text(Path('/proc/sys/kernel/random/boot_id'))
    model.require(seq>0 and guard.BOOT.fullmatch(boot) is not None,
                  'boot-scoped identity unavailable')
    size=inv._number(path/'size',model.MAX//512)*512
    logical=inv._number(path/'queue'/'logical_block_size',65536)
    model.require(size>0 and logical>=512 and logical&(logical-1)==0
                  and size%logical==0,'unsupported block geometry')
    return path,model.digest(dict(domain='ucli-storage-pulse-v1',alias=alias,boot=boot.strip(),
                                  name=name,major=major,minor=minor,seq=seq,
                                  sysfs_path=str(path))),size,logical


def _clock():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def sample(alias):
    guard._alias(alias)
    model.require(sys.platform.startswith('linux'),'storage pulse requires Linux')
    try:
        begin=_clock()
        before=_binding(alias)
        with (before[0]/'stat').open('rb') as stream:
            counters=_parse(stream.read(1025))
        after=_binding(alias)
        end=_clock()
        model.require(before==after,'device binding or geometry changed')
        model.require(0<=begin<=end<=model.MAX and end-begin<=MAX_WINDOW_NS,
                      'counter observation window exceeds bound')
    except (OSError,UnicodeError,RecursionError,AttributeError):
        raise ValueError('block statistics unavailable') from None
    payload=dict(FLAGS,binding_sha256=before[1],capacity_bytes=before[2],
                 logical_sector_bytes=before[3],begin_boottime_ns=begin,
                 end_boottime_ns=end,counters=counters)
    return dict(payload,sample_sha256=model.digest(payload))


def validate(record,pin):
    _sha(pin)
    model.fields(record,' '.join(FLAGS)+' binding_sha256 capacity_bytes logical_sector_bytes '
                 'begin_boottime_ns end_boottime_ns counters sample_sha256')
    for key,value in FLAGS.items():
        model.require(type(record[key]) is type(value) and record[key]==value,
                      'unsupported pulse sample envelope')
    _sha(record['binding_sha256'])
    size=model.uint(record['capacity_bytes'],1)
    logical=model.uint(record['logical_sector_bytes'],512)
    model.require(logical<=65536 and logical&(logical-1)==0 and size%logical==0,
                  'invalid sample geometry')
    a,b=model.uint(record['begin_boottime_ns']),model.uint(record['end_boottime_ns'])
    model.require(a<=b and b-a<=MAX_WINDOW_NS,'invalid observation window')
    model.fields(record['counters'],' '.join(KEYS))
    for value in record['counters'].values():
        model.uint(value)
    _sha(record['sample_sha256'])
    payload={k:v for k,v in record.items() if k!='sample_sha256'}
    model.require(hmac.compare_digest(model.digest(payload),record['sample_sha256'])
                  and hmac.compare_digest(record['sample_sha256'],pin),
                  'retained pulse sample digest mismatch')
    return record


def compare(baseline,current,expected_before,expected_after):
    a,b=validate(baseline,expected_before),validate(current,expected_after)
    model.require(hmac.compare_digest(a['binding_sha256'],b['binding_sha256']),
                  'boot-scoped device binding mismatch')
    model.require(a['capacity_bytes']==b['capacity_bytes']
                  and a['logical_sector_bytes']==b['logical_sector_bytes'],
                  'device geometry changed')
    low=b['begin_boottime_ns']-a['end_boottime_ns']
    high=b['end_boottime_ns']-a['begin_boottime_ns']
    model.require(MIN_INTERVAL_NS<=low<=high<=MAX_INTERVAL_NS,
                  'overlapping, reversed or out-of-range observation interval')
    delta={k:b['counters'][k]-a['counters'][k] for k in KEYS if k!='in_flight'}
    model.require(all(v>=0 for v in delta.values()),'counter reset, wrap or regression')
    # 512-byte kernel accounting sectors, not logical device sectors.
    quantities=dict(read_bytes=delta['read_sectors']*512,
                    write_bytes=delta['write_sectors']*512,
                    discard_bytes=delta['discard_sectors']*512,
                    read_operations=delta['read_ios'],write_operations=delta['write_ios'])
    model.require(all(v<=model.MAX for v in quantities.values()),'counter delta exceeds bound')
    # Integer conservative rate bounds based on possible sampling times.
    rates={k:dict(min_per_second=v*1_000_000_000//high,
                  max_per_second=(v*1_000_000_000+low-1)//low)
           for k,v in quantities.items()}
    model.require(all(x['max_per_second']<=model.MAX for x in rates.values()),
                  'counter rate exceeds bound')
    return model.envelope('storage-pulse-delta',ok=True,
                          interval_min_ns=low,interval_max_ns=high,
                          deltas=delta,quantities=quantities,rate_bounds=rates,
                          in_flight_before=a['counters']['in_flight'],
                          in_flight_after=b['counters']['in_flight'],
                          before_sha256=expected_before,after_sha256=expected_after,
                          counter_origin_verified=False,persistent_identity_verified=False,
                          hardware_health_verified=False,filesystem_capacity_verified=False,
                          atomic_snapshot=False,disk_write_supported=False)


def compare_files(before_path,after_path,expected_before,expected_after):
    _sha(expected_before)
    _sha(expected_after)
    before=validate(model.read_record(before_path),expected_before)
    return compare(before,model.read_record(after_path),expected_before,expected_after)


def live(before_path,alias,expected_before):
    _sha(expected_before)
    guard._alias(alias)
    before=validate(model.read_record(before_path),expected_before)
    after=sample(alias)
    return compare(before,after,expected_before,after['sample_sha256'])
