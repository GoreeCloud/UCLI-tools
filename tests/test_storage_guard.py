import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_guard as g
from ucli.cli import main


def sample(**kwargs):
    usage = dict(observed_mounts=0, holder_links=0, slave_links=0,
                 active_swaps_systemwide=0, multi_device_filesystem_observed=False,
                 read_only_member=False, virtual_device=False)
    usage.update(kwargs)
    return dict(binding_sha256='a'*64, partition_count=2, usage=usage)


class GuardPolicyTests(unittest.TestCase):
    def test_invalid_alias_before_observation(self):
        for alias in ('../disk','/dev/sda','a/b','.','', 'a'*256,'a\nb'):
            with self.subTest(alias=alias),patch.object(g,'_sample') as observe:
                with self.assertRaises(ValueError):
                    g.inspect(alias)
                observe.assert_not_called()

    def test_digest_validation_before_read(self):
        with patch.object(g,'_observe') as observe, self.assertRaises(ValueError):
            g.recheck('fixture','x'*64)
        observe.assert_not_called()

    def test_clean_is_not_authorization(self):
        with patch.object(g,'_observe',return_value=sample()):
            r=g.recheck('fixture','a'*64)
        self.assertTrue(r['ok'])
        self.assertTrue(r['binding_matches'])
        for key in ('execution_authorized','atomic_snapshot','other_mount_namespaces_checked',
                    'open_device_handles_checked','filesystem_compatibility_verified',
                    'persistent_identity_verified','disk_write_supported'):
            self.assertFalse(r[key])

    def test_each_usage_indicator_blocks(self):
        for field in sample()['usage']:
            with self.subTest(field=field),patch.object(g,'_observe',return_value=sample(**{field:1})):
                r=g.recheck('fixture','a'*64)
                self.assertTrue(r['binding_matches'])
                self.assertFalse(r['ok'])
                self.assertEqual(r['observed_blockers'],[field])

    def test_stale_binding(self):
        with patch.object(g,'_observe',return_value=sample()):
            r=g.recheck('fixture','b'*64)
        self.assertFalse(r['binding_matches'])
        self.assertFalse(r['ok'])

    def test_platform_denial(self):
        with patch.object(g.sys,'platform','darwin'),patch.object(g,'_sample') as observe:
            with self.assertRaisesRegex(ValueError,'requires Linux'):
                g.inspect('fixture')
            observe.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux observation')
    def test_changing_samples(self):
        with patch.object(g,'_sample',side_effect=[sample(),sample(observed_mounts=1)]):
            with self.assertRaisesRegex(ValueError,'changed'):
                g.inspect('fixture')

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux observation')
    def test_unavailable_evidence_sanitized(self):
        with patch.object(g,'_sample',side_effect=OSError('private detail')):
            with self.assertRaisesRegex(ValueError,'evidence unavailable') as error:
                g.inspect('fixture')
        self.assertNotIn('private detail',str(error.exception))

    def test_mount_parse(self):
        data=b'31 20 8:1 / / rw shared:1 - ext4 /dev/fake rw\n32 31 0:42 / /nested rw - btrfs /dev/fake rw\n'
        self.assertEqual(g._mounts(data),[(8,1,b'ext4'),(0,42,b'btrfs')])

    def test_bad_mount_records(self):
        for data in (b'',b'bad',b'1 2 bad / / rw - ext4 /dev/x rw\n',
                     b'1 2 8:0 / / rw - ext4 /dev/x rw extra\n',
                     b'1 2 8:0 / / rw - ext4 /dev/x rw\n'*2):
            with self.subTest(data=data),self.assertRaises(ValueError):
                g._mounts(data)

    def test_swap_parse(self):
        header=b'Filename\tType\tSize\tUsed\tPriority\n'
        self.assertEqual(g._swaps(header),0)
        self.assertEqual(g._swaps(header+b'/dev/fake partition 100 0 -2\n'),1)
        for data in (b'',b'bad',header+b'bad\n'):
            with self.subTest(data=data),self.assertRaises(ValueError):
                g._swaps(data)

    def test_proc_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'record'
            p.write_bytes(b'x'*65)
            with patch.object(g,'PROC_LIMIT',64),self.assertRaises(ValueError):
                g._read_proc(p)

    def test_partition_without_slaves_directory(self):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            (root/'holders').mkdir()
            (root/'holders'/'known').touch()
            self.assertEqual(g._relations(root,{'known'},True),[['known'],[]])
            # A whole device must still expose both directories.
            with self.assertRaises(FileNotFoundError):
                g._relations(root,{'known'})
            # An existing slaves directory is always checked.
            (root/'slaves').mkdir()
            (root/'slaves'/'unknown').touch()
            with self.assertRaises(ValueError):
                g._relations(root,{'known'},True)

    def test_partition_without_holders_directory_refused(self):
        with tempfile.TemporaryDirectory() as work:
            with self.assertRaises(FileNotFoundError):
                g._relations(Path(work),set(),True)

    def test_relations(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'holders').mkdir()
            (root/'slaves').mkdir()
            (root/'holders'/'known').touch()
            self.assertEqual(g._relations(root,{'known'}),[['known'],[]])
            (root/'slaves'/'unknown').touch()
            with self.assertRaisesRegex(ValueError,'unresolved'):
                g._relations(root,{'known'})

    def test_cli_exit_and_no_apply(self):
        for usage,expected in ((sample(),0),(sample(holder_links=1),1)):
            out=io.StringIO()
            with patch.object(g,'_observe',return_value=usage),contextlib.redirect_stdout(out):
                self.assertEqual(main(['storage','guard-recheck','fixture','a'*64]),expected)
            self.assertFalse(json.loads(out.getvalue())['execution_authorized'])
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','guard-inspect','fixture','--apply'])
