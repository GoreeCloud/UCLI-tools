import unittest
from contextlib import contextmanager
from dataclasses import replace
from ucli.artifact_retention import Artifact, plan
from ucli.artifact_transaction import Recovery, UncertainTransaction, execute


def item(n, **kw):
    return replace(Artifact("Android", "fixture", "build%d.apk" % n, n, 100+n,
                            "%064x" % n, "id%d" % n, '"e%d"' % n, True), **kw)


class Fixture:
    """In-memory trusted adapter; no actual filesystem or network writes."""
    def __init__(self):
        self.items = [item(n) for n in (3,4,5)]
        self.staged = item(6, file_id="", etag="")
        self.intent = False
        self.held = False
        self.events = []
        self.fault = None
        self.complete = True

    @contextmanager
    def lock(self, platform, product):
        if self.held or (platform, product) != ("Android", "fixture"):
            raise ValueError("scope or busy")
        self.held = True
        try:
            yield
        finally:
            self.held = False

    def check(self):
        assert self.held

    def pending(self):
        self.check()
        return self.intent

    def inventory(self):
        self.check()
        return list(self.items), self.complete

    def verify_stage(self, artifact):
        self.check()
        return self.staged

    def prepare_recovery(self, artifact):
        self.check()
        self.events.append("backup")
        if self.fault == "backup-drift":
            self.items[-1] = replace(self.items[-1], etag='"drift"')
        return Recovery(artifact, "receipt-"+artifact.file_id)

    def begin(self, expected, recovery):
        self.check()
        self.events.append("begin")
        self.intent = True
        if self.fault == "interrupt":
            raise KeyboardInterrupt()
        if self.fault == "begin":
            raise OSError("uncertain")

    def verify_recovery(self, receipt):
        self.check()
        return self.fault != "recovery"

    def retire(self, receipt):
        self.check()
        self.events.append("retire")
        self.items.remove(receipt.artifact)
        if self.fault == "retire":
            raise OSError("uncertain")
        if self.fault == "retire-drift":
            self.items.append(item(9))

    def publish(self, artifact):
        self.check()
        self.events.append("publish")
        assert len(self.items) < 3
        self.items.append(item(artifact.build))
        if self.fault == "publish":
            raise OSError("uncertain")
        if self.fault == "bad-bytes":
            self.items[-1] = replace(self.items[-1], sha256="a"*64)

    def finish(self, digest):
        self.check()
        self.events.append("finish")
        if self.fault == "finish":
            raise OSError("uncertain")
        self.intent = False


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.a = Fixture()
        self.p = plan("Android", "fixture", self.a.items, complete=True, incoming=self.a.staged)

    def run_tx(self):
        return execute(self.a, self.p, approved=True)

    def test_rotation(self):
        self.assertEqual(len(self.run_tx()), 64)
        self.assertEqual([a.build for a in self.a.items], [4,5,6])
        self.assertEqual(self.a.events, ["backup","begin","retire","publish","finish"])
        self.assertFalse(self.a.intent)

    def test_no_approval_and_busy(self):
        with self.assertRaises(ValueError):
            execute(self.a,self.p)
        self.a.held=True
        with self.assertRaises(ValueError):
            self.run_tx()
        self.assertEqual(self.a.events, [])

    def test_drift_and_incomplete(self):
        self.a.complete=False
        with self.assertRaises(ValueError):
            self.run_tx()
        self.a.complete=True
        self.a.items.append(item(7))
        with self.assertRaises(ValueError):
            self.run_tx()
        self.assertEqual(self.a.events, [])

    def test_bad_stage(self):
        self.a.staged=replace(self.a.staged, size=1)
        with self.assertRaises(ValueError):
            self.run_tx()
        self.assertEqual(self.a.events, [])

    def test_drift_during_recovery_preparation(self):
        self.a.fault="backup-drift"
        with self.assertRaises(ValueError):
            self.run_tx()
        self.assertEqual(self.a.events, ["backup"])
        self.assertFalse(self.a.intent)

    def test_uncertain_stages_never_retry(self):
        for fault, events in [
            ("begin", ["backup","begin"]),
            ("recovery", ["backup","begin"]),
            ("retire", ["backup","begin","retire"]),
            ("retire-drift", ["backup","begin","retire"]),
            ("publish", ["backup","begin","retire","publish"]),
            ("bad-bytes", ["backup","begin","retire","publish"]),
            ("finish", ["backup","begin","retire","publish","finish"])]:
            with self.subTest(fault=fault):
                self.a=Fixture()
                self.a.fault=fault
                with self.assertRaises(UncertainTransaction):
                    self.run_tx()
                self.assertEqual(self.a.events, events)
                self.assertTrue(self.a.intent)
                with self.assertRaises(UncertainTransaction):
                    self.run_tx()
                self.assertEqual(self.a.events, events)

    def test_reconcile_and_noop(self):
        self.a.items=[item(n) for n in (1,2,3,4,5)]
        self.p=plan("Android","fixture",self.a.items,complete=True)
        self.run_tx()
        self.assertEqual([a.build for a in self.a.items],[3,4,5])
        self.assertEqual(self.a.events,["backup","backup","begin","retire","retire","finish"])
        self.a.events.clear()
        self.p=plan("Android","fixture",self.a.items,complete=True)
        self.run_tx()
        self.assertEqual(self.a.events,[])

    def test_interruption_does_not_clear_intent(self):
        self.a.fault="interrupt"
        with self.assertRaises(KeyboardInterrupt):
            self.run_tx()
        self.assertTrue(self.a.intent)
        self.assertFalse(self.a.held)
        with self.assertRaises(UncertainTransaction):
            self.run_tx()
        self.assertEqual(self.a.events,["backup","begin"])

    def test_invalid_recovery_receipt(self):
        self.a.prepare_recovery=lambda artifact: Recovery(artifact,"")
        with self.assertRaises(ValueError):
            self.run_tx()
        self.assertFalse(self.a.intent)
        self.assertEqual(self.a.events,[])
