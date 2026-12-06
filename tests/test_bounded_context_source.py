"""Opt-in bounded context profile: isolated subprocesses, fictional data."""
import hashlib
import json
import sys
import unittest
from unittest.mock import patch
import test_context_source as legacy_fixture
from ucli import context_source as cs

# Reuse setup without collecting the legacy TestCase a second time.
@unittest.skipUnless(sys.platform.startswith("linux"), "Linux worker only")
class BoundedContextTests(unittest.TestCase):
    def setUp(self):
        f=legacy_fixture.ContextSourceTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        script=f.script.replace("gc-services 0.3.10", "gc-services 0.3.11-dev")
        script=script.replace("len(sys.argv)==8", "len(sys.argv)==10")
        script=script.replace('out=pathlib.Path(sys.argv[7])',
            'assert sys.argv[8]=="--max-bytes"\nlimit=int(sys.argv[9])\nif len(raw)>limit: sys.exit(1)\nout=pathlib.Path(sys.argv[7])')
        self.assertNotEqual(script,f.script)
        f.helper.write_text(script)
        f.save()

    def acquire(self,approved=True,pin=None):
        f=self.f
        with patch("ucli.context_source.Path.home",return_value=f.home):
            return cs.acquire_bounded_context(f.config,f.pin if pin is None else pin,approved=approved)

    def test_exact_version_and_per_record_limits(self):
        f=self.f
        result=self.acquire()
        self.assertEqual(tuple(result),cs.RECORDS)
        self.assertNotIn("Synthetic",repr(result))
        self.assertEqual(f.calls()[0],["--version"])
        self.assertEqual(len(f.calls()),9)
        for name,args in zip(cs.RECORDS,f.calls()[1:]):
            self.assertEqual(args[:5],["transfer","opencloud","snapshot","--path",f.values["dav_root"]+"/"+name])
            self.assertEqual(args[-2:],["--max-bytes",str(cs.MAX_RECORD)])

    def test_remaining_budget_is_not_metadata_allowance(self):
        f=self.f
        total=sum(len(("Synthetic "+name).encode()) for name in cs.RECORDS)
        with patch.object(cs,"MAX_TOTAL",total):
            self.assertEqual(len(self.acquire()),8)
        expected=len(("Synthetic "+cs.RECORDS[-1]).encode())
        self.assertEqual(f.calls()[-1][-2:],["--max-bytes",str(expected)])
        self.assertLess(expected,cs.MAX_MANIFEST)

    def test_budget_refusal_stops_no_retry_and_fresh_recovery(self):
        f=self.f
        first=len(("Synthetic "+cs.RECORDS[0]).encode())
        with patch.object(cs,"MAX_TOTAL",first-1):
            with self.assertRaisesRegex(cs.AcquisitionRefused,"^AI-OS context acquisition refused$"):
                self.acquire()
        self.assertEqual(len(f.calls()),2)
        self.assertEqual(f.calls()[-1][-1],str(first-1))
        f.log.unlink()
        self.assertEqual(len(self.acquire()),8)

    def test_no_downgrade_or_legacy_auto_upgrade(self):
        f=self.f
        with self.assertRaises(cs.AcquisitionRefused):f.acquire()
        self.assertEqual(f.calls(),[["--version"]])
        f.log.unlink()
        f.helper.write_text(f.script)
        f.save()
        with self.assertRaises(cs.AcquisitionRefused):self.acquire()
        self.assertEqual(f.calls(),[["--version"]])

    def test_approval_and_hash_pin_before_process(self):
        f=self.f
        for approved,pin in [(False,f.pin),(1,f.pin),(True,"0"*64)]:
            with self.assertRaises(cs.AcquisitionRefused):self.acquire(approved,pin)
        self.assertEqual(f.calls(),[])
        f.helper.write_text(f.helper.read_text()+"\n# modified")
        with self.assertRaises(cs.AcquisitionRefused):self.acquire()
        self.assertEqual(f.calls(),[])

    def test_outage_drift_oversize_bad_metadata_no_partial(self):
        f=self.f
        for mode in ("outage","drift","oversize","bad-meta"):
            f.log.unlink(missing_ok=True)
            f.mode.write_text(mode)
            with self.assertRaises(cs.AcquisitionRefused):self.acquire()
            self.assertEqual(len(f.calls()),2)
        f.mode.write_text("clean")
        self.assertEqual(len(self.acquire()),8)

