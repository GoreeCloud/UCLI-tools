"""DiskRescue diagnosis and fixed synthetic recovery tests."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_storage_table import fixture
from ucli import storage_rescue as r
from ucli import storage_table as t
from ucli.cli import main


class PolicyTests(unittest.TestCase):
    def test_no_target_or_apply(self):
        for value in ('/dev/example','--apply','--backend=/tmp/example'):
            with self.subTest(value=value),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                main(['storage','rescue-selftest',value])

    def test_non_linux_refusal(self):
        with patch.object(t.sys,'platform','darwin'),self.assertRaisesRegex(ValueError,'requires Linux'):
            r.diagnose('unused','512')

    def test_invalid_sector(self):
        with patch.object(t.sys,'platform','linux'),patch.object(t.os,'lstat') as read:
            with self.assertRaisesRegex(ValueError,'sector size'):
                r.diagnose('unused','1024')
            read.assert_not_called()


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux image admission')
class RescueTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/'fixture.img'
        fixture(self.path)

    def flip(self,offset):
        with self.path.open('r+b') as stream:
            stream.seek(offset)
            value=stream.read(1)
            stream.seek(offset)
            stream.write(bytes([value[0]^1]))

    def check(self,sector='512'):
        before=hashlib.sha256(self.path.read_bytes()).hexdigest()
        result=r.diagnose(self.path,sector)
        self.assertEqual(before,hashlib.sha256(self.path.read_bytes()).hexdigest())
        for field in ('execution_authorized','repair_supported','disk_write_supported',
                      'intended_table_verified','whole_image_verified','atomic_snapshot'):
            self.assertFalse(result[field])
        self.assertNotIn('PRIVATE',json.dumps(result))
        return result

    def test_healthy(self):
        result=self.check()
        self.assertTrue(result['ok'])
        self.assertEqual(result['status'],'redundant-match')
        self.assertIsNone(result['surviving_copy'])
        for side in ('primary','backup'):
            self.assertTrue(result[side]['valid'])
            self.assertEqual(result[side]['partition_count'],1)

    def test_primary_header_damage(self):
        self.flip(512+56)
        result=self.check()
        self.assertFalse(result['ok'])
        self.assertFalse(result['primary']['header_valid'])
        self.assertEqual(result['surviving_copy'],'backup')
        self.assertEqual(result['status'],'backup-only-valid')
        with self.assertRaises(ValueError):
            t.audit(self.path,'512')

    def test_backup_header_damage(self):
        self.flip(8191*512+56)
        result=self.check()
        self.assertFalse(result['backup']['header_valid'])
        self.assertEqual(result['surviving_copy'],'primary')

    def test_primary_entry_crc(self):
        self.flip(1024+56)
        result=self.check()
        self.assertTrue(result['primary']['header_valid'])
        self.assertFalse(result['primary']['table_valid'])
        self.assertEqual(result['surviving_copy'],'backup')

    def test_backup_entry_crc(self):
        self.flip((8191-32)*512+56)
        result=self.check()
        self.assertTrue(result['backup']['header_valid'])
        self.assertFalse(result['backup']['table_valid'])
        self.assertEqual(result['surviving_copy'],'primary')

    def test_valid_conflict_no_selection(self):
        fixture(self.path,backup_change=True)
        result=self.check()
        self.assertTrue(result['primary']['valid'])
        self.assertTrue(result['backup']['valid'])
        self.assertFalse(result['ok'])
        self.assertEqual(result['status'],'conflicting-valid-copies')
        self.assertIsNone(result['surviving_copy'])

    def test_both_headers_bad(self):
        self.flip(512)
        self.flip(8191*512)
        result=self.check()
        self.assertEqual(result['status'],'no-valid-copy')
        self.assertIsNone(result['surviving_copy'])

    def test_invalid_protective_mbr_blocks_selection(self):
        self.flip(510)
        self.flip(512)
        result=self.check()
        self.assertFalse(result['protective_mbr_valid'])
        self.assertEqual(result['status'],'backup-only-valid')
        self.assertIsNone(result['surviving_copy'])

    def test_bad_geometry_despite_correct_crc(self):
        fixture(self.path,partitions=((2048,4095),(3000,5000)))
        result=self.check()
        self.assertEqual(result['status'],'no-valid-copy')
        for side in ('primary','backup'):
            self.assertTrue(result[side]['table_valid'])
            self.assertFalse(result[side]['geometry_valid'])

    def test_4k_profile(self):
        fixture(self.path,4096)
        self.assertTrue(self.check('4096')['ok'])
        self.flip(4096+56)
        self.assertEqual(self.check('4096')['surviving_copy'],'backup')

    def test_reject_symlink_and_fifo(self):
        link=self.path.with_name('link')
        link.symlink_to(self.path)
        fifo=self.path.with_name('fifo')
        os.mkfifo(fifo)
        for p in (link,fifo):
            with self.assertRaises(ValueError):
                r.diagnose(p,'512')

    def test_changing_diagnosis_refused(self):
        with patch.object(r,'_inspect',side_effect=[{'status':'a'},{'status':'b'}]),self.assertRaisesRegex(ValueError,'changed between'):
            r.diagnose(self.path,'512')

    def test_cli_health_exit(self):
        for expected in (0,1):
            if expected:
                self.flip(512)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(['storage','rescue-diagnose',str(self.path),'512']),expected)
            self.assertFalse(json.loads(out.getvalue())['execution_authorized'])

    def test_synthetic_cleanup_on_failure(self):
        seen=[]
        def fail(backend,root):
            seen.append(root)
            (root/'scratch').write_bytes(b'fixture')
            raise ValueError('injected')
        with patch.object(r.native,'_backend',return_value='/fixed/backend'),patch.object(r,'_scenario',side_effect=fail):
            with self.assertRaisesRegex(ValueError,'injected'):
                r.selftest()
        self.assertEqual(len(seen),1)
        self.assertFalse(seen[0].exists())

    @unittest.skipUnless(hasattr(os,'geteuid') and os.geteuid()!=0 and Path('/usr/sbin/sgdisk').is_file(),'nonroot native backend required')
    def test_actual_four_fault_recovery(self):
        result=r.selftest()
        self.assertTrue(result['workspace_cleaned'])
        self.assertEqual(len(result['cases']),4)
        for case in result['cases']:
            self.assertTrue(case['exact_image_restored'])
            self.assertTrue(case['original_preserved'])
            self.assertTrue(case['damaged_input_preserved'])
        self.assertFalse(result['execution_authorized'])
