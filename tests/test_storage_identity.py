import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_identity as i
from ucli.cli import main

EUI='eui.0123456789abcdef'
ALIAS='nvme-'+EUI


def sample():
    return dict(identity_sha256=i._pin(EUI),geometry_sha256='b'*64,
                observation_sha256='c'*64,observed_wwid_records=1)


class PolicyTests(unittest.TestCase):
    def test_alias_refusal_before_observation(self):
        for value in ('../disk','/dev/nvme0n1','nvme-serial','nvme-'+EUI+'-part1',
                      'nvme-eui.'+'0'*16,'nvme-eui.'+'f'*32,'nvme-eui.1234',
                      'nvme-eui.'+'A'*16,'nvme-eui.'+'1'*17):
            with self.subTest(value=value),patch.object(i,'_sample') as observe:
                with self.assertRaises(ValueError):
                    i.inspect(value)
                observe.assert_not_called()

    def test_valid_identifier_profiles(self):
        self.assertEqual(i._alias(ALIAS),EUI)
        self.assertEqual(i._alias('nvme-eui.'+'12'*16),'eui.'+'12'*16)

    def test_wrong_pin_before_io(self):
        with patch.object(i,'_observe') as observe:
            with self.assertRaises(ValueError):
                i.recheck(ALIAS,'bad','b'*64)
            observe.assert_not_called()

    def test_identity_and_geometry_independent(self):
        for ident,geom,expected in ((i._pin(EUI),'b'*64,True),
                                    ('a'*64,'b'*64,False),
                                    (i._pin(EUI),'a'*64,False)):
            with self.subTest(ident=ident,geom=geom),patch.object(i,'_observe',return_value=sample()):
                r=i.recheck(ALIAS,ident,geom)
                self.assertEqual(r['ok'],expected)
                self.assertFalse(r['execution_authorized'])
                self.assertFalse(r['actual_cross_boot_verified'])
                self.assertFalse(r['persistent_identity_verified'])
                self.assertNotIn(EUI,json.dumps(r))
                self.assertNotIn('observation_sha256',r)

    def test_platform_denial(self):
        with patch.object(i.sys,'platform','darwin'),patch.object(i,'_sample') as observe:
            with self.assertRaises(ValueError):
                i.inspect(ALIAS)
            observe.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux observation')
    def test_changed_samples(self):
        with patch.object(i,'_sample',side_effect=[sample(),dict(sample(),observation_sha256='d'*64)]):
            with self.assertRaisesRegex(ValueError,'changed between samples'):
                i.inspect(ALIAS)

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux observation')
    def test_os_failure_sanitized(self):
        with patch.object(i,'_sample',side_effect=OSError(EUI)):
            with self.assertRaisesRegex(ValueError,'evidence unavailable') as error:
                i.inspect(ALIAS)
        self.assertNotIn(EUI,str(error.exception))

    def test_cli_refusal_and_match(self):
        for pin,code in ((i._pin(EUI),0),('a'*64,1)):
            out=io.StringIO()
            with patch.object(i,'_observe',return_value=sample()),contextlib.redirect_stdout(out):
                self.assertEqual(main(['storage','identity-recheck',ALIAS,pin,'b'*64]),code)
            self.assertFalse(json.loads(out.getvalue())['execution_authorized'])
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','identity-inspect',ALIAS,'--apply'])


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux sysfs-shaped fixtures')
class NamespaceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)
        self.root=self.base/'class';self.root.mkdir()
        self.devices=self.base/'devices';self.devices.mkdir()
        self.mapping=self.base/'mapping';self.mapping.mkdir()
        self.boot=self.base/'boot';self.boot.write_text('01234567-1234-1234-1234-123456789abc\n')
        self.target=self.add_disk('nvme0n1','259:0',EUI,1)
        self.resolve=('nvme0n1',259,0)

    def add_disk(self,name,number,wwid,seq):
        p=self.devices/'pci'/name
        p.mkdir(parents=True)
        (p/'queue').mkdir()
        for k,v in {'dev':number,'size':'65536','ro':'0','diskseq':str(seq),
                    'queue/logical_block_size':'512','wwid':wwid}.items():
            (p/k).write_text(v+'\n')
        (self.root/name).symlink_to(p,target_is_directory=True)
        (self.mapping/number).symlink_to(p,target_is_directory=True)
        return p

    def observe(self):
        paths={'/sys/class/block':self.root,'/sys/devices':self.devices,
               '/sys/dev/block':self.mapping,'/proc/sys/kernel/random/boot_id':self.boot}
        with patch.object(i,'Path',side_effect=lambda value:paths[value]), \
             patch.object(i.guard,'_resolve',return_value=self.resolve):
            return i.inspect(ALIAS)

    def test_two_samples_and_cross_boot_model(self):
        a=self.observe()
        self.boot.write_text('11234567-1234-1234-1234-123456789abc\n')
        (self.target/'diskseq').write_text('9\n')
        b=self.observe()
        self.assertEqual(a['identity_sha256'],b['identity_sha256'])
        self.assertEqual(a['geometry_sha256'],b['geometry_sha256'])
        self.assertFalse(b['actual_cross_boot_verified'])

    def test_geometry_change_separate_pin(self):
        a=self.observe()
        (self.target/'size').write_text('131072\n')
        b=self.observe()
        self.assertEqual(a['identity_sha256'],b['identity_sha256'])
        self.assertNotEqual(a['geometry_sha256'],b['geometry_sha256'])

    def test_duplicate_identifier_refused(self):
        self.add_disk('nvme1n1','259:1',EUI,2)
        with self.assertRaisesRegex(ValueError,'ambiguous'):
            self.observe()

    def test_missing_other_nvme_identifier_refused(self):
        other=self.add_disk('nvme1n1','259:1','eui.'+'2'*16,2)
        (other/'wwid').unlink()
        with self.assertRaisesRegex(ValueError,'WWID unavailable'):
            self.observe()

    def test_wrong_alias_identifier(self):
        (self.target/'wwid').write_text('eui.'+'2'*16+'\n')
        with self.assertRaisesRegex(ValueError,'ambiguous'):
            self.observe()

    def test_wrong_kernel_mapping(self):
        self.resolve=('nvme0n1',259,9)
        with self.assertRaisesRegex(ValueError,'mapping inconsistent'):
            self.observe()

    def test_missing_generation(self):
        (self.target/'diskseq').write_text('0\n')
        with self.assertRaisesRegex(ValueError,'generation unavailable'):
            self.observe()
