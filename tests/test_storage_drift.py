"""Strict topology validation and advisory drift detection."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_drift as d
from ucli import storage_plan as m
from ucli.cli import main


def disk(name='fixture', minor=0, size=65536*512, sector=4096):
    return dict(kernel_name=name, major=8, minor=minor, size_bytes=size,
                logical_sector_bytes=sector, kind='whole-block-device', read_only=False)


def partition():
    return dict(kernel_name='fixture1', major=8, minor=1, size_bytes=8192*512,
                logical_sector_bytes=4096, kind='partition', parent='fixture',
                partition_number=1, start_bytes=2048*512,
                end_bytes_exclusive=10240*512, read_only=False)


def record(*rows):
    rows = list(rows)
    return dict(d.FLAGS, devices=rows, topology_sha256=m.digest(rows))


class DriftTests(unittest.TestCase):
    def setUp(self):
        self.base = record(disk(), partition())
        self.pin = self.base['topology_sha256']

    def compare(self, current):
        return d.compare(self.base,current,self.pin)

    def test_match_is_not_authorization(self):
        r=self.compare(self.base)
        self.assertTrue(r['ok'])
        self.assertEqual(r['unchanged_record_count'],2)
        for key in ('record_origin_verified','same_host_verified','persistent_identity_verified',
                    'atomic_snapshot','execution_authorized','disk_write_supported'):
            self.assertFalse(r[key])

    def test_added_removed_changed(self):
        changed=disk(size=131072*512)
        changed['read_only']=True
        r=self.compare(record(changed,disk('other',2)))
        self.assertFalse(r['ok'])
        self.assertEqual(r['added_kernel_names'],['other'])
        self.assertEqual(r['removed_kernel_names'],['fixture1'])
        self.assertEqual(r['changed_records'],[dict(kernel_name='fixture',
                         changed_fields=['read_only','size_bytes'],device_number_changed=False)])

    def test_reenumeration_not_identity(self):
        r=self.compare(record(disk(minor=4),partition()))
        self.assertEqual(r['changed_records'][0]['changed_fields'],['minor'])
        self.assertTrue(r['changed_records'][0]['device_number_changed'])
        r=self.compare(record(disk('other')))
        self.assertEqual(r['removed_kernel_names'],['fixture','fixture1'])
        self.assertFalse(r['persistent_identity_verified'])

    def test_changed_partition_extent(self):
        p=partition()
        p.update(size_bytes=4096*512,end_bytes_exclusive=6144*512)
        r=self.compare(record(disk(),p))
        self.assertEqual(r['changed_records'][0]['changed_fields'],
                         ['end_bytes_exclusive','size_bytes'])

    def test_stale_pin_even_if_records_match(self):
        with self.assertRaisesRegex(ValueError,'retained baseline digest mismatch'):
            d.compare(self.base,self.base,'0'*64)

    def test_tampered_digest(self):
        r=copy.deepcopy(self.base)
        r['devices'][0]['read_only']=True
        with self.assertRaisesRegex(ValueError,'topology digest mismatch'):
            self.compare(r)

    def test_false_or_forged_envelope(self):
        for key,value in [('execution_authorized',True),('schema_version',True),
                          ('stable_identity_verified',True),('consecutive_samples_match',False),
                          ('extra',1),('source','untrusted')]:
            r=dict(self.base,**{key:value})
            with self.subTest(key=key),self.assertRaises(ValueError):
                d.validate(r)

    def test_noncanonical_order(self):
        with self.assertRaisesRegex(ValueError,'noncanonical'):
            d.validate(record(partition(),disk()))

    def test_duplicate_name_or_number(self):
        for rows in [(disk(),disk(minor=1)),(disk(),disk('other'))]:
            with self.subTest(rows=rows),self.assertRaises(ValueError):
                d.validate(record(*rows))

    def test_invalid_kernel_fields(self):
        for key,value in [('kernel_name','../disk'),('major',True),('minor',-1),
                          ('size_bytes',1),('logical_sector_bytes',0),
                          ('logical_sector_bytes',513),('read_only',0),('kind',[]),
                          ('unknown','private')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                d.validate(record(dict(disk(),**{key:value})))

    def test_bad_parent_or_extent(self):
        for p in [dict(partition(),parent='missing'),dict(partition(),partition_number=0),
                  dict(partition(),start_bytes=1),dict(partition(),end_bytes_exclusive=0),
                  dict(partition(),logical_sector_bytes=512)]:
            with self.subTest(p=p),self.assertRaises(ValueError):
                d.validate(record(disk(),p))
        with self.assertRaises(ValueError):
            d.validate(record(disk(size=4096),partition()))

    def test_duplicate_partition_index(self):
        with self.assertRaisesRegex(ValueError,'extent or index'):
            d.validate(record(disk(),partition(),dict(partition(),kernel_name='fixture2',minor=2)))

    def test_device_limit(self):
        with patch.object(d.inv,'MAX_DEVICES',1),self.assertRaises(ValueError):
            d.validate(self.base)

    def test_bad_pin_before_io(self):
        with patch.object(d.model,'read_record') as read, self.assertRaises(ValueError):
            d.live('unused','invalid')
        read.assert_not_called()

    def test_stale_pin_before_live_or_current_read(self):
        with patch.object(d.model,'read_record',return_value=self.base) as read, \
                patch.object(d.inv,'inventory') as live:
            with self.assertRaises(ValueError):
                d.live('unused','0'*64)
            live.assert_not_called()
            with self.assertRaises(ValueError):
                d.compare_files('base','current','0'*64)
            self.assertEqual(read.call_count,2)

    @unittest.skipUnless(sys.platform.startswith('linux'),'Linux bounded record loading')
    def test_cli_match_and_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory)/'base.json'
            current=Path(directory)/'current.json'
            base.write_text(json.dumps(self.base))
            for data,expected in [(self.base,0),(record(disk()),1)]:
                current.write_text(json.dumps(data))
                output=io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(main(['storage','drift-compare',str(base),
                                           str(current),self.pin]),expected)
                self.assertFalse(json.loads(output.getvalue())['execution_authorized'])
            with patch.object(d.inv,'inventory',return_value=self.base), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(['storage','drift-live',str(base),self.pin]),0)

    def test_empty_inventory(self):
        empty=record()
        self.assertTrue(d.compare(empty,empty,empty['topology_sha256'])['ok'])

    def test_no_apply(self):
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','drift-live','base',self.pin,'--apply'])
