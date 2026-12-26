"""Independent synthetic GPT image construction and rejection fixtures."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zlib

from ucli import storage_table
from ucli.cli import main


def fixture(path, sector=512, partitions=((2048,4095),), count=128,
            backup_change=False, duplicate_guid=False):
    total = 8192
    span = (count*128+sector-1)//sector
    first, last = 2+span, total-2-span
    table = bytearray(span*sector)
    for i,(lo,hi) in enumerate(partitions):
        offset = i*128
        table[offset:offset+16] = b'T'*16
        table[offset+16:offset+32] = (1 if duplicate_guid else i+1).to_bytes(16,'little')
        struct.pack_into('<QQ',table,offset+32,lo,hi)
        table[offset+56:offset+70] = 'PRIVATE'.encode('utf-16le')
    other_table = bytearray(table)
    if backup_change:
        other_table[56] ^= 1

    def header(current, other, table_lba, data):
        raw = bytearray(sector)
        raw[:8] = b'EFI PART'
        struct.pack_into('<II',raw,8,65536,92)
        struct.pack_into('<QQQQ',raw,24,current,other,first,last)
        raw[56:72] = b'D'*16
        struct.pack_into('<QIII',raw,72,table_lba,count,128,
                         zlib.crc32(data[:count*128]))
        struct.pack_into('<I',raw,16,zlib.crc32(raw[:92]))
        return raw

    mbr = bytearray(sector)
    mbr[450] = 0xee
    struct.pack_into('<II',mbr,454,1,total-1)
    mbr[510:512] = b'\x55\xaa'
    with path.open('wb') as stream:
        stream.truncate(total*sector)
        for lba,data in [(0,mbr),(1,header(1,total-1,2,table)),(2,table),
                         (total-1-span,other_table),
                         (total-1,header(total-1,1,total-1-span,other_table))]:
            stream.seek(lba*sector)
            stream.write(data)


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux regular image admission')
class TableTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'fixture.img'
        fixture(self.path)

    def inspect(self, sector='512'):
        return storage_table.audit(self.path,sector)

    def change(self, offset, value):
        with self.path.open('r+b') as stream:
            stream.seek(offset)
            stream.write(value)

    def test_valid_and_unchanged(self):
        before = hashlib.sha256(self.path.read_bytes()).hexdigest()
        result = self.inspect()
        self.assertEqual(result['geometry']['partitions'],[dict(id='partition-1',start=2048,end=4096)])
        self.assertTrue(result['crc_verified'])
        self.assertTrue(result['primary_backup_match'])
        self.assertFalse(result['execution_authorized'])
        self.assertFalse(result['whole_image_verified'])
        self.assertFalse(result['stable_identity_verified'])
        self.assertNotIn('PRIVATE',json.dumps(result))
        self.assertEqual(before,hashlib.sha256(self.path.read_bytes()).hexdigest())

    def test_4k(self):
        fixture(self.path,4096)
        self.assertEqual(self.inspect('4096')['geometry']['sector_bytes'],4096)
        with self.assertRaises(ValueError):
            self.inspect('512')

    def test_empty_table(self):
        fixture(self.path,partitions=())
        self.assertEqual(self.inspect()['geometry']['partitions'],[])

    def test_bad_primary_header(self):
        self.change(512+56,b'X')
        with self.assertRaisesRegex(ValueError,'header CRC'):
            self.inspect()

    def test_bad_backup_header(self):
        self.change(8191*512+56,b'X')
        with self.assertRaisesRegex(ValueError,'header CRC'):
            self.inspect()

    def test_bad_table_crc(self):
        self.change(1024+56,b'X')
        with self.assertRaisesRegex(ValueError,'table CRC'):
            self.inspect()

    def test_independently_valid_disagreeing_backup(self):
        fixture(self.path,backup_change=True)
        with self.assertRaisesRegex(ValueError,'headers disagree'):
            self.inspect()

    def test_overlap(self):
        fixture(self.path,partitions=((2048,4095),(3000,5000)))
        with self.assertRaisesRegex(ValueError,'overlapping'):
            self.inspect()

    def test_outside_usable(self):
        fixture(self.path,partitions=((1,4095),))
        with self.assertRaisesRegex(ValueError,'outside usable'):
            self.inspect()

    def test_duplicate_partition_guid(self):
        fixture(self.path,partitions=((2048,3000),(4000,5000)),duplicate_guid=True)
        with self.assertRaisesRegex(ValueError,'duplicate'):
            self.inspect()

    def test_hybrid_mbr(self):
        self.change(466,b'\x83')
        with self.assertRaisesRegex(ValueError,'hybrid'):
            self.inspect()

    def test_truncation(self):
        with self.path.open('r+b') as stream:
            stream.truncate(8191*512)
        with self.assertRaises(ValueError):
            self.inspect()

    def test_special_input(self):
        link=self.path.with_name('link')
        link.symlink_to(self.path)
        fifo=self.path.with_name('fifo')
        os.mkfifo(fifo)
        for path in (link,fifo,self.path.parent):
            with self.subTest(path=path),self.assertRaises(ValueError):
                storage_table.audit(path,'512')

    def test_changed_samples(self):
        result=self.inspect()
        with patch.object(storage_table,'_inspect',side_effect=[result,{}]):
            with self.assertRaisesRegex(ValueError,'between observations'):
                self.inspect()

    def test_payload_not_verified(self):
        before=self.inspect()['metadata_sha256']
        self.change(2048*512,b'payload')
        self.assertEqual(before,self.inspect()['metadata_sha256'])

    def test_cli(self):
        out,err=io.StringIO(),io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(main(['storage','image-audit',str(self.path),'512']),0)
        self.assertTrue(json.loads(out.getvalue())['ok'])
        self.change(510,b'\0')
        with contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(['storage','image-audit',str(self.path),'512']),1)


class PlatformTests(unittest.TestCase):
    def test_unsupported_platform(self):
        with patch.object(storage_table.sys,'platform','win32'):
            with self.assertRaisesRegex(ValueError,'requires Linux'):
                storage_table.audit('not-opened','512')
