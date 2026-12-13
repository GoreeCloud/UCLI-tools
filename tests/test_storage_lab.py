"""Independent GPT fixtures, exact entry changes and fail-closed rehearsal."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

from test_storage_table import fixture
from ucli import storage_lab as lab
from ucli.cli import main


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux regular image admission')
class LabTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.before, self.after, self.request = (Path(directory.name)/name for name in ('before.img','after.img','request.json'))
        fixture(self.before)
        fixture(self.after, partitions=((2048,4095),(4096,6143)))
        self.req = dict(operation='create', id='partition-2', start=4096, end=6144,
                        created_entry_sha256=self.entry_digest(self.after,1))
        self.save()

    def entry_digest(self,path,index):
        with path.open('rb') as stream:
            stream.seek(1024+128*index)
            return hashlib.sha256(stream.read(128)).hexdigest()

    def save(self):
        self.request.write_text(json.dumps(self.req))

    def plan(self):
        return lab.image_plan(self.before,'512',self.request)

    def run_rehearsal(self,digest=None):
        return lab.rehearse(self.before,self.after,'512',self.request,
                            digest or self.plan()['plan_sha256'])

    def change(self,path,offset,value):
        with path.open('r+b') as stream:
            stream.seek(offset)
            stream.write(value)

    def alter_entry(self,path,index,offset,value):
        # Mutate independent fixture metadata, recalculate both table/header CRCs.
        with path.open('r+b') as stream:
            stream.seek(1024)
            entries = bytearray(stream.read(128*128))
            entries[index*128+offset:index*128+offset+len(value)] = value
            for header_lba,entry_lba in [(1,2),(8191,8159)]:
                stream.seek(entry_lba*512)
                stream.write(entries)
                stream.seek(header_lba*512)
                header=bytearray(stream.read(512))
                struct.pack_into('<I',header,88,zlib.crc32(entries))
                struct.pack_into('<I',header,16,0)
                struct.pack_into('<I',header,16,zlib.crc32(header[:92]))
                stream.seek(header_lba*512)
                stream.write(header)

    def test_create_success_read_only(self):
        hashes = [hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.before,self.after)]
        result = self.run_rehearsal()
        self.assertTrue(result['ok'])
        self.assertTrue(all(result['checks'].values()))
        self.assertFalse(result['execution_authorized'])
        self.assertFalse(result['whole_image_verified'])
        self.assertFalse(result['filesystem_payload_verified'])
        self.assertFalse(result['atomic_pair_snapshot'])
        self.assertEqual(hashes,[hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.before,self.after)])
        self.assertNotIn('PRIVATE',json.dumps(result))

    def test_resize_and_delete(self):
        self.req=dict(operation='resize',id='partition-1',start=2048,end=6144,created_entry_sha256=None)
        fixture(self.after,partitions=((2048,6143),))
        self.save()
        self.assertTrue(self.run_rehearsal()['ok'])
        self.req=dict(operation='delete',id='partition-1',start=None,end=None,created_entry_sha256=None)
        self.save()
        fixture(self.after,partitions=())
        self.assertTrue(self.run_rehearsal()['ok'])

    def test_stale_plan(self):
        old=self.plan()['plan_sha256']
        self.change(self.before,0,b'X')
        result=self.run_rehearsal(old)
        self.assertFalse(result['checks']['reviewed_plan_matches'])
        self.assertFalse(result['ok'])

    def test_created_entry_digest_mismatch(self):
        self.alter_entry(self.after,1,56,b'Z')
        result=self.run_rehearsal()
        self.assertTrue(result['checks']['projected_geometry_matches'])
        self.assertFalse(result['checks']['target_entry_matches'])
        self.assertFalse(result['ok'])

    def test_other_entry_changed(self):
        self.alter_entry(self.after,0,56,b'Z')
        result=self.run_rehearsal()
        self.assertTrue(result['checks']['projected_geometry_matches'])
        self.assertFalse(result['checks']['other_entries_unchanged'])
        self.assertFalse(result['ok'])

    def test_resize_non_geometry_change(self):
        self.req=dict(operation='resize',id='partition-1',start=2048,end=6144,created_entry_sha256=None)
        self.save()
        fixture(self.after,partitions=((2048,6143),))
        self.alter_entry(self.after,0,56,b'Z')
        self.assertFalse(self.run_rehearsal()['checks']['target_entry_matches'])

    def test_geometry_mismatch(self):
        fixture(self.after,partitions=((2048,4095),(4096,7167)))
        self.assertFalse(self.run_rehearsal()['checks']['projected_geometry_matches'])

    def test_mbr_change(self):
        self.change(self.after,0,b'X')
        self.assertFalse(self.run_rehearsal()['checks']['protective_mbr_unchanged'])

    def test_disk_guid_change_with_valid_crc(self):
        with self.after.open('r+b') as stream:
            for lba in (1,8191):
                stream.seek(lba*512)
                raw=bytearray(stream.read(512))
                raw[56:72]=b'Q'*16
                struct.pack_into('<I',raw,16,0)
                struct.pack_into('<I',raw,16,zlib.crc32(raw[:92]))
                stream.seek(lba*512)
                stream.write(raw)
        result=self.run_rehearsal()
        self.assertTrue(result['checks']['projected_geometry_matches'])
        self.assertFalse(result['checks']['header_fields_unchanged'])

    def test_4k_resize(self):
        fixture(self.before,4096)
        fixture(self.after,4096,partitions=((2048,4351),))
        self.req=dict(operation='resize',id='partition-1',start=2048,end=4352,created_entry_sha256=None)
        self.save()
        planned=lab.image_plan(self.before,'4096',self.request)
        result=lab.rehearse(self.before,self.after,'4096',self.request,planned['plan_sha256'])
        self.assertTrue(result['ok'])

    def test_invalid_request(self):
        for change in [dict(id='partition-129'),dict(id='partition-02'),dict(created_entry_sha256=None),
                       dict(id='partition-1'),dict(operation='apply'),dict(start=True)]:
            original=self.req
            self.req=dict(original,**change)
            self.save()
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.plan()
            self.req=original

    def test_invalid_digest_before_reads(self):
        with patch.object(lab.table,'_observe') as observe, self.assertRaises(ValueError):
            lab.rehearse(self.before,self.after,'512',self.request,'invalid')
        observe.assert_not_called()

    def test_pair_change(self):
        before=lab.table._observe(self.before,'512',details=True)
        after=lab.table._observe(self.after,'512',details=True)
        digest=self.plan()['plan_sha256']
        with patch.object(lab.table,'_observe',side_effect=[before,after,after]),self.assertRaisesRegex(ValueError,'changed'):
            self.run_rehearsal(digest)

    def test_invalid_after_table(self):
        self.change(self.after,512+56,b'Z')
        with self.assertRaises(ValueError):
            self.run_rehearsal()

    def test_cli_mismatch_exit_and_no_apply(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(io.StringIO()):
            code=main(['storage','image-rehearse',str(self.before),str(self.after),'512',
                       str(self.request),'0'*64])
        self.assertEqual(code,1)
        self.assertFalse(json.loads(out.getvalue())['ok'])
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
            main(['storage','image-plan',str(self.before),'512',str(self.request),'--apply'])
        self.assertEqual(error.exception.code,2)

    def test_payload_outside_scope(self):
        self.change(self.after,2048*512,b'payload')
        result=self.run_rehearsal()
        self.assertTrue(result['ok'])
        self.assertFalse(result['filesystem_payload_verified'])
