"""FileSystemIQ safety-boundary and plan-binding tests."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_filesystem as f
from ucli import storage_plan as m
from ucli.cli import main

MIB = 1024*1024


class FileSystemTests(unittest.TestCase):
    def setUp(self):
        self.geometry = dict(schema_version=1,disk_id='fixture',sector_bytes=512,
                             total_sectors=131072,usable_start=34,usable_end=131039,
                             partitions=[dict(id='one',start=2048,end=67584)])
        self.request = dict(operation='resize',id='one',start=2048,end=34816)
        self.record = dict(schema_version=1,baseline_sha256=m.digest(self.geometry),
                           partition_id='one',filesystem_type='ext4',
                           layout='direct-single-device',filesystem_bytes=32*MIB,
                           mount_state='unmounted',integrity_state='checked-clean')

    def assess(self, **overrides):
        fs = dict(self.record,**overrides)
        return f.assess(self.geometry,self.request,fs,
                        m.plan(self.geometry,self.request)['plan_sha256'],
                        f.evidence(fs)['evidence_sha256'])

    def test_ext4_shrink_first(self):
        r=self.assess()
        self.assertFalse(r['ok'])
        self.assertTrue(r['filesystem_shrink_required'])
        self.assertFalse(r['filesystem_fits_projected_partition'])
        self.assertEqual(r['projected_partition_bytes'],16*MIB)
        self.assertIn('filesystem-shrink-required-before-partition-change',r['observed_blockers'])
        self.assertEqual(r['advisory_sequence'][0],'separate-offline-ext4-shrink-and-verify')

    def test_actual_smaller_size_fits_but_never_authorizes(self):
        r=self.assess(filesystem_bytes=16*MIB)
        self.assertTrue(r['ok'])
        self.assertTrue(r['filesystem_fits_projected_partition'])
        self.assertFalse(r['filesystem_shrink_required'])
        for key in ('execution_authorized','filesystem_probe_performed',
                    'minimum_filesystem_size_verified','filesystem_resize_supported','disk_write_supported'):
            self.assertFalse(r[key])
        self.assertTrue(r['caller_supplied_unverified'])

    def test_xfs_required_shrink_refused(self):
        r=self.assess(filesystem_type='xfs')
        self.assertFalse(r['ok'])
        self.assertIn('filesystem-shrink-not-qualified',r['observed_blockers'])

    def test_xfs_existing_smaller_extent_not_a_filesystem_shrink(self):
        r=self.assess(filesystem_type='xfs',filesystem_bytes=8*MIB)
        self.assertTrue(r['ok'])
        self.assertFalse(r['filesystem_shrink_required'])
        self.assertFalse(r['execution_authorized'])

    def test_btrfs_separate_mounted_stage(self):
        r=self.assess(filesystem_type='btrfs')
        self.assertFalse(r['ok'])
        self.assertIn('separate-qualified-mounted-btrfs-shrink-and-verify',r['advisory_sequence'])

    def test_growth_order(self):
        self.request['end']=100352
        for fs in ('ext4','xfs','btrfs'):
            with self.subTest(fs=fs):
                r=self.assess(filesystem_type=fs)
                self.assertTrue(r['ok'])
                self.assertEqual(r['direction'],'grow')
                self.assertEqual(r['projected_partition_bytes'],48*MIB)
                self.assertEqual(r['advisory_sequence'][0],'review-partition-expansion-first')
                self.assertFalse(r['execution_authorized'])

    def test_delete_refused(self):
        self.request=dict(operation='delete',id='one',start=None,end=None)
        r=self.assess()
        self.assertFalse(r['ok'])
        self.assertIn('destructive-delete-not-admitted',r['observed_blockers'])
        self.assertFalse(r['filesystem_shrink_required'])

    def test_each_layout_and_health_blocker(self):
        for key,value in [('layout','stacked'),('layout','multi-device'),('layout','unknown'),
                          ('filesystem_type','unknown'),('filesystem_bytes',None),
                          ('filesystem_bytes',33*MIB),('filesystem_bytes',513),
                          ('mount_state','unknown'),('mount_state','mounted-rw'),
                          ('mount_state','mounted-ro'),('integrity_state','dirty'),
                          ('integrity_state','unknown')]:
            with self.subTest(key=key,value=value):
                args=dict(filesystem_bytes=8*MIB);args[key]=value
                r=self.assess(**args)
                self.assertFalse(r['ok'])
                self.assertTrue(r['observed_blockers'])

    def test_invalid_record_values(self):
        for key,value in [('schema_version',True),('schema_version',2),
                          ('baseline_sha256','x'*64),('partition_id','../one'),
                          ('filesystem_type','ntfs'),('filesystem_type',[]),
                          ('layout',False),('filesystem_bytes',True),('filesystem_bytes',0),
                          ('filesystem_bytes',-1),('filesystem_bytes',1<<63),
                          ('mount_state',0),('integrity_state','verified'),('extra',1)]:
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):
                f.validate(dict(self.record,**{key:value}))

    def test_missing_field(self):
        r=dict(self.record);del r['filesystem_bytes']
        with self.assertRaises(ValueError):
            f.evidence(r)

    def test_plan_pin_mismatch(self):
        with self.assertRaisesRegex(ValueError,'partition plan digest mismatch'):
            f.assess(self.geometry,self.request,self.record,'a'*64,m.digest(self.record))

    def test_evidence_pin_mismatch(self):
        with self.assertRaisesRegex(ValueError,'filesystem evidence digest mismatch'):
            f.assess(self.geometry,self.request,self.record,
                     m.plan(self.geometry,self.request)['plan_sha256'],'a'*64)

    def test_other_partition_or_geometry_refused(self):
        for update in (dict(partition_id='two'),dict(baseline_sha256='a'*64)):
            with self.subTest(update=update),self.assertRaisesRegex(ValueError,'not bound'):
                self.assess(**update)

    def test_create_refused(self):
        self.request=dict(operation='create',id='two',start=67584,end=69632)
        with self.assertRaisesRegex(ValueError,'existing partition'):
            self.assess(partition_id='two')

    def test_bad_pin_before_io(self):
        with patch.object(f.model,'read_record') as read,self.assertRaises(ValueError):
            f.assess_files('a','b','c','bad','a'*64)
        read.assert_not_called()

    def test_stale_plan_before_evidence_read(self):
        with patch.object(f.model,'read_record',side_effect=[self.geometry,self.request]) as read:
            with self.assertRaisesRegex(ValueError,'plan digest mismatch'):
                f.assess_files('a','b','c','a'*64,'b'*64)
            self.assertEqual(read.call_count,2)

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux record loading')
    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            g,q,e=[root/name for name in ('geometry','request','evidence')]
            g.write_text(json.dumps(self.geometry));q.write_text(json.dumps(self.request))
            pin=m.plan(self.geometry,self.request)['plan_sha256']
            for size,code in ((32*MIB,1),(16*MIB,0)):
                r=dict(self.record,filesystem_bytes=size)
                e.write_text(json.dumps(r))
                out=io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(['storage','filesystem-evidence',str(e)]),0)
                evidence_pin=json.loads(out.getvalue())['evidence_sha256']
                out=io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(main(['storage','filesystem-assess',str(g),str(q),str(e),
                                           pin,evidence_pin]),code)
                self.assertFalse(json.loads(out.getvalue())['execution_authorized'])

    def test_no_apply(self):
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','filesystem-assess','a','b','c','a'*64,'b'*64,'--apply'])
