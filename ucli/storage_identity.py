"""PartitionGuard durable-style NVMe namespace observations, never admission."""
import hmac
from pathlib import Path
import re
import sys

from . import storage_guard as guard
from . import storage_inventory as inv
from . import storage_plan as model

EUI = re.compile(r'eui\.(?:[0-9a-f]{16}|[0-9a-f]{32})\Z', re.ASCII)
NAME = re.compile(r'nvme[0-9]+n[0-9]+\Z', re.ASCII)


def _identifier(value):
    model.require(type(value) is str and EUI.fullmatch(value) is not None,
                  'unsupported NVMe EUI identifier')
    digits = value[4:]
    model.require(any(c != '0' for c in digits) and any(c != 'f' for c in digits),
                  'invalid sentinel NVMe EUI identifier')
    return value


def _alias(value):
    guard._alias(value)
    model.require(value.startswith('nvme-'), 'requires NVMe EUI by-id alias')
    return _identifier(value[5:])


def _pin(wwid):
    return model.digest(dict(schema_version=1, domain='ucli-nvme-eui-identity', wwid=wwid))


def _sample(alias):
    expected = _alias(alias)
    name, major, minor = guard._resolve(alias)
    model.require(NAME.fullmatch(name) is not None, 'requires whole NVMe namespace')
    root, devices = Path('/sys/class/block'), Path('/sys/devices')
    rows = inv._collect(root, devices)
    target = next((r for r in rows if r['kernel_name']==name), None)
    model.require(target is not None and target['kind']=='whole-block-device'
                  and (target['major'],target['minor'])==(major,minor),
                  'namespace mapping inconsistent')
    sys_path = (root/name).resolve(strict=True)
    model.require(not sys_path.is_relative_to(devices/'virtual')
                  and (Path('/sys/dev/block')/f'{major}:{minor}').resolve(strict=True)==sys_path,
                  'unsupported virtual or inconsistent namespace')
    seq = inv._number(sys_path/'diskseq')
    model.require(seq > 0, 'kernel disk generation unavailable')
    boot = inv._text(Path('/proc/sys/kernel/random/boot_id'))
    model.require(guard.BOOT.fullmatch(boot) is not None, 'kernel boot identity unavailable')
    # Only read the documented NVMe namespace WWID attribute. Reject ambiguity
    # among observed namespaces, including unsupported/multipath-style names
    # exposing the same value. Never read serials, payload or device nodes.
    matching = []
    observed = 0
    for row in rows:
        if row['kind'] != 'whole-block-device':
            continue
        path = (root/row['kernel_name']).resolve(strict=True)
        model.require(path.is_relative_to(devices), 'namespace outside trusted sysfs')
        try:
            wwid = inv._text(path/'wwid').strip()
        except FileNotFoundError:
            # Missing WWID on a visible NVMe namespace is not silently ignored.
            model.require(not row['kernel_name'].startswith('nvme'),
                          'NVMe namespace WWID unavailable')
            continue
        observed += 1
        if wwid.lower() == expected:
            matching.append(row['kernel_name'])
    model.require(matching == [name], 'missing or ambiguous NVMe EUI observation')
    actual = _identifier(inv._text(sys_path/'wwid').strip())
    model.require(actual == expected, 'alias and namespace identifier disagree')
    model.require(guard._resolve(alias)==(name,major,minor)
                  and inv._number(sys_path/'diskseq')==seq,
                  'namespace changed during observation')
    # Retain ephemeral details only for comparing consecutive observations.
    return dict(identity_sha256=_pin(actual),
                geometry_sha256=model.digest(dict(size_bytes=target['size_bytes'],
                                           logical_sector_bytes=target['logical_sector_bytes'])),
                observation_sha256=model.digest(dict(boot=boot.strip(),seq=seq,rows=rows,
                                                    matching=matching,observed=observed)),
                observed_wwid_records=observed)


def _observe(alias):
    _alias(alias)
    model.require(sys.platform.startswith('linux'), 'namespace identity requires Linux')
    try:
        a,b = _sample(alias),_sample(alias)
    except (OSError, UnicodeError, RecursionError):
        raise ValueError('namespace identity evidence unavailable') from None
    model.require(a==b, 'namespace identity evidence changed between samples')
    return a


def _receipt(sample):
    return model.envelope('nvme-eui-identity-observation',
                          identity_sha256=sample['identity_sha256'],
                          geometry_sha256=sample['geometry_sha256'],
                          observed_wwid_records=sample['observed_wwid_records'],
                          samples_match=True, observed_identifier_unique=True,
                          cross_boot_comparable=True, actual_cross_boot_verified=False,
                          hardware_authenticity_verified=False,
                          persistent_identity_verified=False, atomic_snapshot=False,
                          disk_write_supported=False)


def inspect(alias):
    return _receipt(_observe(alias))


def recheck(alias, expected_identity_sha256, expected_geometry_sha256):
    for value in (expected_identity_sha256,expected_geometry_sha256):
        model.require(type(value) is str and model.SHA.fullmatch(value) is not None,
                      'expected lowercase SHA-256')
    receipt = _receipt(_observe(alias))
    identity = hmac.compare_digest(receipt['identity_sha256'],expected_identity_sha256)
    geometry = hmac.compare_digest(receipt['geometry_sha256'],expected_geometry_sha256)
    return dict(receipt,kind='nvme-eui-identity-recheck',
                identity_matches=identity,geometry_matches=geometry,ok=identity and geometry)
