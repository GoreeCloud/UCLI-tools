"""StoragePulse counter profile, interval and evidence safety tests."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from ucli import storage_pulse as p
from ucli import storage_plan as m
from ucli.cli import main


def record(start=0,end=10_000_000,**updates):
    payload=dict(p.FLAGS,binding_sha256='a'*64,capacity_bytes=4096*100,
                 logical_sector_bytes=4096,begin_boottime_ns=start,
                 end_boottime_ns=end,counters=dict.fromkeys(p.KEYS,100))
    payload.update(updates)
    return dict(payload,sample_sha256=m.digest(payload))


class PulseTests(unittest.TestCase):
    def setUp(self):
        self.a=record()
        self.b=record(1_010_000_000,1_020_000_000,
                      counters=dict(self.a['counters'],read_sectors=108,write_sectors=116,
                                    read_ios=102,write_ios=104,in_flight=1))

    def compare(self,a=None,b=None):
        a=a or self.a;b=b or self.b
        return p.compare(a,b,a['sample_sha256'],b['sample_sha256'])

    def test_units_bounds_and_gauge(self):
        r=self.compare()
        self.assertEqual(r['interval_min_ns'],1_000_000_000)
        self.assertEqual(r['interval_max_ns'],1_020_000_000)
        self.assertEqual(r['quantities']['read_bytes'],4096)
        self.assertEqual(r['quantities']['write_bytes'],8192)
        self.assertEqual(r['rate_bounds']['read_bytes'],dict(min_per_second=4015,max_per_second=4096))
        self.assertNotIn('in_flight',r['deltas'])
        self.assertEqual(r['in_flight_after'],1)
        for key in ('execution_authorized','hardware_health_verified','persistent_identity_verified',
                    'counter_origin_verified','filesystem_capacity_verified','atomic_snapshot','disk_write_supported'):
            self.assertFalse(r[key])

    def test_zero_activity(self):
        r=self.compare(b=record(1_010_000_000,1_020_000_000))
        self.assertTrue(all(v==0 for v in r['quantities'].values()))

    def test_counter_profile(self):
        raw=b'  '+b' '.join(str(i).encode() for i in range(17))+b'\n'
        self.assertEqual(p._parse(raw),dict(zip(p.KEYS,range(17))))
        for data in (b'1 '*11,b'1 '*18,b'-1 '+b'1 '*16,b'1 '*8+b'\n'+b'1 '*9,
                     b'1'*1025,b'9'*19+b' '+b'1 '*16):
            with self.subTest(data=data[:20]),self.assertRaises(ValueError):
                p._parse(data)

    def test_pin_mismatch(self):
        with self.assertRaisesRegex(ValueError,'retained pulse'):
            p.compare(self.a,self.b,'0'*64,self.b['sample_sha256'])

    def test_recomputed_current_pin_refused(self):
        b=record(1_010_000_000,1_020_000_000)
        with self.assertRaisesRegex(ValueError,'retained pulse'):
            p.compare(self.a,b,self.a['sample_sha256'],self.b['sample_sha256'])

    def test_schema_and_values(self):
        for k,v in (('schema_version',True),('extra',0),('binding_sha256','bad'),
                    ('capacity_bytes',1),('logical_sector_bytes',513),
                    ('end_boottime_ns',p.MAX_WINDOW_NS+1),
                    ('counters',dict(self.a['counters'],read_ios=True)),
                    ('counters',dict(self.a['counters'],other=0))):
            with self.subTest(k=k),self.assertRaises(ValueError):
                r=record(**{k:v})
                p.validate(r,r['sample_sha256'])

    def test_binding_and_geometry(self):
        for change in (dict(binding_sha256='b'*64),dict(capacity_bytes=4096*200),
                       dict(logical_sector_bytes=512)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.compare(b=record(1_010_000_000,1_020_000_000,**change))

    def test_bad_intervals(self):
        for start,end in ((0,1),(10_000_000,11_000_000),(10_000_001,11_000_000),
                          (p.MAX_INTERVAL_NS,p.MAX_INTERVAL_NS+1)):
            with self.subTest(start=start),self.assertRaisesRegex(ValueError,'interval'):
                self.compare(b=record(start,end))

    def test_reset_and_overflow(self):
        for change in (dict(read_ios=99),dict(flush_ms=99),dict(read_sectors=m.MAX),
                       dict(write_ios=m.MAX)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.compare(b=record(11_000_000,11_000_000,counters=dict(self.a['counters'],**change)))

    def test_bad_pin_before_io(self):
        with patch.object(p.model,'read_record') as read,self.assertRaises(ValueError):
            p.compare_files('a','b','a'*64,'bad')
        read.assert_not_called()

    def test_live_stale_pin_before_observation(self):
        with patch.object(p.model,'read_record',return_value=self.a),patch.object(p,'sample') as sample:
            with self.assertRaises(ValueError):
                p.live('base','fixture','b'*64)
            sample.assert_not_called()

    def test_bad_alias_and_platform(self):
        with patch.object(p,'_binding') as bind:
            with self.assertRaises(ValueError):
                p.sample('../disk')
            with patch.object(p.sys,'platform','darwin'),self.assertRaises(ValueError):
                p.sample('fixture')
            bind.assert_not_called()

    def test_cli_no_mutation(self):
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
            main(['storage','pulse-sample','fixture','--apply'])


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux file and clock semantics')
class ObservationTests(unittest.TestCase):
    def setUp(self):
        work=tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root=Path(work.name)
        (self.root/'stat').write_bytes(b'1 '*17+b'\n')
        self.binding=(self.root,'a'*64,4096*100,4096)

    def test_sample_private_binding(self):
        with patch.object(p,'_binding',return_value=self.binding),patch.object(p,'_clock',side_effect=[1,2]):
            r=p.sample('private-alias')
        self.assertEqual(p.validate(r,r['sample_sha256']),r)
        self.assertNotIn('private-alias',json.dumps(r))
        self.assertNotIn(str(self.root),json.dumps(r))

    def test_binding_change_and_slow_sample(self):
        for bindings,times in (([self.binding,(self.root,'b'*64,4096*100,4096)],[1,2]),
                               ([self.binding,self.binding],[1,p.MAX_WINDOW_NS+2])):
            with patch.object(p,'_binding',side_effect=bindings),patch.object(p,'_clock',side_effect=times):
                with self.assertRaises(ValueError):
                    p.sample('fixture')

    def test_os_error_sanitized(self):
        with patch.object(p,'_binding',side_effect=OSError('private-path')),self.assertRaisesRegex(ValueError,'statistics unavailable') as error:
            p.sample('fixture')
        self.assertNotIn('private-path',str(error.exception))

    def test_actual_cli_record_comparison(self):
        a,b=record(),record(1_010_000_000,1_020_000_000)
        first,second=self.root/'first.json',self.root/'second.json'
        first.write_text(json.dumps(a));second.write_text(json.dumps(b))
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(['storage','pulse-compare',str(first),str(second),
                                   a['sample_sha256'],b['sample_sha256']]),0)
        self.assertTrue(json.loads(out.getvalue())['ok'])
        with patch.object(p,'sample',return_value=b),contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['storage','pulse-live',str(first),'fixture',a['sample_sha256']]),0)
