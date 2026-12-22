"""CloneEngine bounded image and manifest tests."""
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_clone as c
from ucli import storage_plan as m
from ucli.cli import main


def record(data):
    payload = dict(c.FLAGS, image_bytes=len(data),
                   image_sha256=hashlib.sha256(data).hexdigest(),
                   chunk_sha256=[hashlib.sha256(data[i:i+c.CHUNK]).hexdigest()
                                 for i in range(0,len(data),c.CHUNK)])
    return dict(payload,manifest_sha256=m.digest(payload))


class ManifestPolicyTests(unittest.TestCase):
    def test_validation(self):
        r=record(b'fixture')
        self.assertEqual(c.validate(r,r['manifest_sha256']),r)

    def test_recomputed_manifest_not_retained_pin(self):
        old=record(b'fixture')
        other=record(b'changed')
        with self.assertRaisesRegex(ValueError,'retained image manifest'):
            c.validate(other,old['manifest_sha256'])

    def test_malformed_fields(self):
        base=record(b'fixture')
        for key,value in [('schema_version',True),('execution_authorized',True),
                          ('image_bytes',0),('image_bytes',True),('image_bytes',c.LIMIT+1),
                          ('image_sha256','x'*64),('chunk_sha256',[]),
                          ('chunk_sha256',['x'*64]),('chunk_bytes',512),
                          ('extra','unexpected')]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                c.validate(dict(base,**{key:value}),base['manifest_sha256'])

    def test_invalid_manifest_before_image_read(self):
        with patch.object(c,'_observe') as read,self.assertRaises(ValueError):
            c.verify_record('never-open',record(b'fixture'),'0'*64)
        read.assert_not_called()

    def test_invalid_pin_before_record_read(self):
        with patch.object(c.model,'read_record') as read,self.assertRaises(ValueError):
            c.verify('never-open','never-open','bad')
        read.assert_not_called()

    def test_platform_refusal(self):
        with patch.object(c.sys,'platform','darwin'),patch.object(c.os,'lstat') as read:
            with self.assertRaisesRegex(ValueError,'requires Linux'):
                c.manifest('unused')
            read.assert_not_called()

    def test_short_and_growing_reads(self):
        for data,size in [(b'a',2),(b'ab',1)]:
            with self.subTest(data=data),self.assertRaises(ValueError):
                c._scan(io.BytesIO(data),size)

    def test_no_caller_target_or_apply(self):
        for argument in ('/dev/fake','--apply'):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                main(['storage','clone-selftest',argument])


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux inode admission')
class ImageTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/'image'
        self.data=b'a'*c.CHUNK+b'b'*512
        self.path.write_bytes(self.data)
        self.manifest=c.manifest(self.path)
        self.pin=self.manifest['manifest_sha256']

    def verify(self):
        return c.verify_record(self.path,self.manifest,self.pin)

    def test_actual_full_and_partial_chunk_hashes(self):
        self.assertEqual(self.manifest,record(self.data))
        r=self.verify()
        self.assertTrue(r['ok'])
        self.assertFalse(r['execution_authorized'])
        self.assertFalse(r['provenance_verified'])

    def test_same_size_corruption_localized(self):
        with self.path.open('r+b') as stream:
            stream.seek(c.CHUNK+13)
            stream.write(b'x')
        r=self.verify()
        self.assertTrue(r['size_matches'])
        self.assertFalse(r['ok'])
        self.assertFalse(r['content_sha256_matches'])
        self.assertEqual(r['changed_chunk_indices'],[1])

    def test_truncation_and_extension(self):
        self.path.write_bytes(self.data[:c.CHUNK])
        r=self.verify()
        self.assertEqual(r['missing_tail_chunks'],1)
        self.assertFalse(r['ok'])
        self.path.write_bytes(self.data+b'z'*c.CHUNK)
        r=self.verify()
        self.assertEqual(r['extra_tail_chunks'],1)
        self.assertFalse(r['size_matches'])
        self.assertFalse(r['ok'])

    def test_refuse_empty_oversized_and_special_files(self):
        self.path.write_bytes(b'')
        with self.assertRaises(ValueError):
            c.manifest(self.path)
        with self.path.open('wb') as stream:
            stream.truncate(c.LIMIT+1)
        with self.assertRaises(ValueError):
            c.manifest(self.path)
        fifo=self.root/'fifo'
        os.mkfifo(fifo)
        link=self.root/'link'
        link.symlink_to(self.path)
        for path in (fifo,link,self.root):
            with self.subTest(path=path.name),self.assertRaises(ValueError):
                c.manifest(path)

    def test_raced_fifo_only_anchored_never_read(self):
        original_open=os.open
        calls=[]
        def swap(path,flags,*args,**kwargs):
            calls.append(flags)
            if len(calls)==1:
                self.path.unlink()
                os.mkfifo(self.path)
            return original_open(path,flags,*args,**kwargs)
        with patch.object(c.os,'open',side_effect=swap),self.assertRaisesRegex(ValueError,'identity changed'):
            c.manifest(self.path)
        self.assertEqual(len(calls),1)
        self.assertTrue(calls[0]&os.O_PATH)

    def test_double_scan_refuses_inconsistent_content(self):
        with patch.object(c,'_scan',side_effect=[{'a':1},{'a':2}]), \
             self.assertRaisesRegex(ValueError,'changed between'):
            c.manifest(self.path)

    def test_cli_match_and_refusal(self):
        path=self.root/'manifest.json'
        path.write_text(json.dumps(self.manifest))
        for data,expected in [(self.data,0),(b'corrupt',1)]:
            self.path.write_bytes(data)
            out=io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(['storage','clone-verify',str(self.path),str(path),self.pin]),expected)
            self.assertFalse(json.loads(out.getvalue())['disk_write_supported'])

    def test_synthetic_cleanup_on_failure(self):
        seen=[]
        def fail(root):
            seen.append(root)
            (root/'scratch').write_bytes(b'synthetic')
            raise ValueError('injected failure')
        with patch.object(c.os,'geteuid',return_value=os.geteuid()), \
             patch.object(c,'_scenario',side_effect=fail):
            if os.geteuid()==0:
                self.skipTest('non-root rehearsal only')
            with self.assertRaisesRegex(ValueError,'injected failure'):
                c.selftest()
        self.assertEqual(len(seen),1)
        self.assertFalse(seen[0].exists())

    @unittest.skipUnless(hasattr(os,'geteuid') and os.geteuid()!=0,'non-root rehearsal only')
    def test_actual_copy_restore_and_corruption(self):
        r=c.selftest()
        for key in ('copy_verified','restored_copy_verified','injected_corruption_detected',
                    'original_and_clone_preserved','workspace_cleaned'):
            self.assertTrue(r[key])
        self.assertEqual(r['changed_chunk_indices'],[1])
        self.assertFalse(r['caller_target_supported'])
        self.assertFalse(r['execution_authorized'])
