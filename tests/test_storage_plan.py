import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_plan as s, registry
from ucli.cli import main


def disk():
    return dict(schema_version=1, disk_id='fixture', sector_bytes=512, total_sectors=65536,
                usable_start=34, usable_end=65503, partitions=[dict(id='one', start=2048, end=8192)])


def req(op='create', id='two', start=8192, end=16384):
    return dict(operation=op, id=id, start=start, end=end)


def pool(**kw):
    return dict(dict(id='pool', capacity_bytes=100, used_bytes=40, reserve_bytes=10,
                     growth_bytes=20, staging_bytes=30), **kw)


class StorageTests(unittest.TestCase):
    def test_atlas(self):
        a = s.atlas(disk())
        self.assertEqual(a['free_bytes'], (65503-34-6144)*512)
        self.assertEqual(len(a['free_extents']), 2)

    def test_create_recheck(self):
        d = disk()
        original = copy.deepcopy(d)
        p = s.plan(d, req())
        self.assertEqual(d, original)
        self.assertFalse(p['execution_authorized'])
        self.assertEqual(len(p['projected_geometry']['partitions']), 2)
        self.assertTrue(s.recheck(d, req(), p['plan_sha256'])['ok'])
        self.assertFalse(s.recheck(d, req(end=18432), p['plan_sha256'])['ok'])

    def test_changed_baseline(self):
        d = disk()
        p = s.plan(d, req())
        d['total_sectors'] += 1
        self.assertFalse(s.recheck(d, req(), p['plan_sha256'])['ok'])

    def test_delete(self):
        p = s.plan(disk(), req('delete', 'one', None, None))
        self.assertEqual(p['risk'], 'destructive-delete')
        self.assertFalse(p['disk_write_supported'])
        self.assertEqual(p['projected_geometry']['partitions'], [])

    def test_resize(self):
        self.assertEqual(s.plan(disk(), req('resize','one',2048,4096))['risk'], 'destructive-shrink')
        self.assertEqual(s.plan(disk(), req('resize','one',2048,16384))['risk'], 'partition-grow')

    def test_invalid_plans(self):
        for r in [req(start=4096), req(start=8193), req(end=65536), req(id='one'),
                  req('resize','one',4096,16384), req('delete','missing',None,None),
                  req('apply'), req(start=True), req(end=8192)]:
            with self.subTest(r=r), self.assertRaises(ValueError):
                s.plan(disk(), r)

    def test_invalid_geometry(self):
        for change in [dict(sector_bytes=1024), dict(total_sectors=True),
                       dict(usable_end=65536), dict(schema_version=True),
                       dict(partitions=[dict(id='one',start=0,end=10)]),
                       dict(partitions=[dict(id='one',start=2048,end=8192),
                                        dict(id='two',start=4096,end=16384)])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                s.atlas(dict(disk(), **change))

    def test_4k(self):
        d = dict(disk(), sector_bytes=4096)
        self.assertEqual(s.atlas(d)['alignment_sectors'], 256)
        self.assertEqual(s.plan(d, req(start=8192,end=8448))['projected_geometry']['partitions'][1]['end'], 8448)

    def test_order_invariance(self):
        d = disk()
        d['partitions'].append(dict(id='two',start=16384,end=18432))
        h = s.atlas(d)['model_sha256']
        d['partitions'].reverse()
        self.assertEqual(s.atlas(d)['model_sha256'], h)

    def test_forecast(self):
        f = s.forecast(dict(schema_version=1,pools=[pool()]))
        self.assertTrue(f['ok'])
        self.assertEqual(f['pools'][0]['headroom_after_reserve_bytes'], 0)
        f = s.forecast(dict(schema_version=1,pools=[pool(staging_bytes=31)]))
        self.assertFalse(f['ok'])
        self.assertEqual(f['pools'][0]['deficit_bytes'], 1)

    def test_invalid_forecast(self):
        for pools in [[], [pool(),pool()], [pool(used_bytes=101)], [pool(growth_bytes=-1)],
                      [pool(staging_bytes=s.MAX)], [pool(capacity_bytes=True)]]:
            with self.subTest(pools=pools), self.assertRaises(ValueError):
                s.forecast(dict(schema_version=1,pools=pools))

    def test_invalid_digest(self):
        with self.assertRaises(ValueError):
            s.recheck(disk(),req(),'X'*64)

    def test_empty_and_full(self):
        d = dict(disk(),partitions=[])
        self.assertEqual(s.atlas(d)['free_bytes'], (65503-34)*512)
        d['partitions'] = [dict(id='full',start=34,end=65503)]
        self.assertEqual(s.atlas(d)['free_bytes'], 0)
        self.assertEqual(s.atlas(d)['largest_extent_bytes'], 0)

    def test_row_limit(self):
        with self.assertRaises(ValueError):
            s.atlas(dict(disk(),partitions=[{}]*129))

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux record loader')
    def test_read_denials(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)/'record'
            for bad in [b'{"a":1,"a":2}', b'{"a":NaN}', b'x'*(s.LIMIT+1), b'\xff']:
                p.write_bytes(bad)
                with self.assertRaises(ValueError):
                    s.read_record(p)
            p.write_text(json.dumps(disk()))
            self.assertEqual(s.read_record(p), disk())
            link = p.with_name('link')
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                s.read_record(link)
            fifo = p.with_name('fifo')
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                s.read_record(fifo)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux record loader')
    def test_raced_fifo_never_opened_for_io(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'record'
            path.write_text(json.dumps(disk()))
            real_open = os.open
            calls = []
            def replace_and_open(name, flags, *args, **kwargs):
                calls.append((name, flags))
                if name == path:
                    path.unlink()
                    os.mkfifo(path)
                return real_open(name, flags, *args, **kwargs)
            with patch.object(s.os, 'open', side_effect=replace_and_open):
                with self.assertRaisesRegex(ValueError, 'identity changed'):
                    s.read_record(path)
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0][1] & os.O_PATH)

    @unittest.skipUnless(sys.platform.startswith('linux'), 'Linux record loader')
    def test_integrated_cli(self):
        def run(*args):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(['storage', *args])
            return code, json.loads(out.getvalue()) if out.getvalue() else None
        with tempfile.TemporaryDirectory() as directory:
            d, r, f = [Path(directory)/name for name in ('disk','request','pool')]
            d.write_text(json.dumps(disk()))
            r.write_text(json.dumps(req()))
            f.write_text(json.dumps(dict(schema_version=1,pools=[pool(staging_bytes=31)])))
            code, result = run('plan', str(d), str(r))
            self.assertEqual(code, 0)
            self.assertEqual(run('recheck', str(d), str(r), result['plan_sha256'])[0], 0)
            self.assertEqual(run('recheck', str(d), str(r), '0'*64)[0], 1)
            self.assertEqual(run('forecast', str(f))[0], 1)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(['storage','plan',str(d),str(r),'--apply'])
            self.assertEqual(error.exception.code, 2)

    def test_registry_deny_remote(self):
        found = [x for x in registry.catalog()['capabilities'] if x['id'].startswith('ucli.storage.')]
        self.assertEqual(len(found), 17)
        for row in found:
            self.assertEqual(row['mesh']['state'], 'required-unqualified')
            self.assertFalse(row['remote_execution_allowed'])
            self.assertFalse(row['mesh']['production_authorized'])

    def test_unsupported_platform(self):
        with patch('ucli.storage_plan.sys.platform', 'win32'):
            with self.assertRaisesRegex(ValueError,'requires Linux'):
                s.read_record('not-opened')
