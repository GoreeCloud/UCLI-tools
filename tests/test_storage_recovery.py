"""RecoveryLab combined integrity and recovery admission tests."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_storage_table import fixture
from ucli import storage_clone as clone
from ucli import storage_recovery as r
from ucli.cli import main


class PolicyTests(unittest.TestCase):
    def test_pin_before_record_read(self):
        with patch.object(r.model,'read_record') as read,self.assertRaises(ValueError):
            r.assess('unused','512','unused','bad')
        read.assert_not_called()

    def test_sector_before_record_read(self):
        with patch.object(r.model,'read_record') as read,self.assertRaises(ValueError):
            r.assess('unused','1024','unused','a'*64)
        read.assert_not_called()

    def test_no_target_or_apply(self):
        for arg in ('/dev/example','--apply','--backend=/tmp/example'):
            with self.subTest(arg=arg),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                main(['storage','recovery-selftest',arg])


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux regular-image evidence')
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root=Path(work.name)
        self.image=self.root/'image'
        fixture(self.image)
        self.record=clone.manifest(self.image)
        self.pin=self.record['manifest_sha256']

    def check(self,record=None,pin=None,sector='512'):
        before=clone.manifest(self.image)
        result=r.assess_record(self.image,sector,record or self.record,pin or self.pin)
        self.assertEqual(clone.manifest(self.image),before)
        for key in ('execution_authorized','provenance_verified','filesystem_verified',
                    'independent_failure_domain_verified','recovery_destination_verified',
                    'atomic_snapshot','restore_supported','disk_write_supported'):
            self.assertFalse(result[key])
        return result

    def flip(self,offset):
        with self.image.open('r+b') as stream:
            stream.seek(offset)
            b=stream.read(1)
            stream.seek(offset)
            stream.write(bytes([b[0]^1]))

    def test_healthy_matching_backup(self):
        result=self.check()
        self.assertTrue(result['ok'])
        self.assertTrue(result['content_matches_manifest'])
        self.assertTrue(result['gpt_redundancy_healthy'])

    def test_payload_damage_with_healthy_gpt(self):
        self.flip(2048*512+3)
        result=self.check()
        self.assertTrue(result['gpt_redundancy_healthy'])
        self.assertFalse(result['content_matches_manifest'])
        self.assertFalse(result['ok'])

    def test_matching_manifest_of_degraded_image_refused(self):
        self.flip(512+56)
        record=clone.manifest(self.image)
        result=self.check(record,record['manifest_sha256'])
        self.assertTrue(result['content_matches_manifest'])
        self.assertFalse(result['gpt_redundancy_healthy'])
        self.assertEqual(result['gpt_status'],'backup-only-valid')
        self.assertFalse(result['ok'])

    def test_conflicting_valid_gpt_refused(self):
        fixture(self.image,backup_change=True)
        record=clone.manifest(self.image)
        result=self.check(record,record['manifest_sha256'])
        self.assertFalse(result['ok'])
        self.assertEqual(result['gpt_status'],'conflicting-valid-copies')

    def test_four_k(self):
        fixture(self.image,4096)
        record=clone.manifest(self.image)
        self.assertTrue(self.check(record,record['manifest_sha256'],'4096')['ok'])

    def test_stale_pin_before_backup_read(self):
        with patch.object(r.table,'_observe') as observe,self.assertRaises(ValueError):
            r.assess_record(self.image,'512',self.record,'a'*64)
        observe.assert_not_called()

    def test_refusal_before_copy_plan(self):
        self.flip(2048*512+3)
        dest=self.root/'refused'
        with patch.object(r.safeexec,'copy_plan') as plan,self.assertRaisesRegex(ValueError,'before copy'):
            r._verified_copy(self.image,dest,self.record,self.pin)
        plan.assert_not_called()
        self.assertFalse(dest.exists())

    def test_composite_observation_changed_refused(self):
        with patch.object(r,'_inspect',side_effect=[{'a':1},{'a':2}]),self.assertRaisesRegex(ValueError,'changed between'):
            r.assess_record(self.image,'512',self.record,self.pin)

    def test_special_file_refused(self):
        fifo=self.root/'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            r.assess_record(fifo,'512',self.record,self.pin)

    def test_oversized_backup_before_content_scan(self):
        with self.image.open('r+b') as stream:
            stream.truncate(clone.LIMIT+1)
        with patch.object(clone,'_scan') as scan,self.assertRaisesRegex(ValueError,'bounded image'):
            r.assess_record(self.image,'512',self.record,self.pin)
        scan.assert_not_called()

    def test_cli_exit(self):
        path=self.root/'manifest.json'
        path.write_text(json.dumps(self.record))
        for expected in (0,1):
            if expected:
                self.flip(2048*512+3)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(['storage','recovery-assess',str(self.image),'512',str(path),self.pin]),expected)
            self.assertFalse(json.loads(out.getvalue())['execution_authorized'])

    def test_cleanup_on_failure(self):
        seen=[]
        def fail(backend,root):
            seen.append(root)
            (root/'scratch').write_bytes(b'fixture')
            raise ValueError('injected')
        with patch.object(r.native,'_backend',return_value='/fixed/backend'),patch.object(r,'_scenario',side_effect=fail):
            with self.assertRaisesRegex(ValueError,'injected'):
                r.selftest()
        self.assertFalse(seen[0].exists())

    @unittest.skipUnless(hasattr(os,'geteuid') and os.geteuid()!=0 and Path('/usr/sbin/sgdisk').is_file(),'nonroot native backend required')
    def test_actual_recovery_lifecycle(self):
        result=r.selftest()
        for key in ('backup_verified','dual_header_and_payload_damage_detected',
                    'exact_restore_verified','corrupt_backup_refused',
                    'refused_destination_absent','original_backup_and_damaged_preserved',
                    'workspace_cleaned'):
            self.assertTrue(result[key])
        self.assertFalse(result['independent_failure_domain_verified'])
        self.assertFalse(result['execution_authorized'])
