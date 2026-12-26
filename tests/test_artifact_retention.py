import unittest
from dataclasses import replace
from ucli.artifact_retention import Artifact, plan, recheck, verify_final


def item(n, **kw):
    a = Artifact("Android", "fixture", "Preview-build%d.apk" % n, n, 100+n,
                 "%064x" % n, "file-%d" % n, '"etag-%d"' % n, True)
    return replace(a, **kw)


class ArtifactRetentionTests(unittest.TestCase):
    def p(self, items, **kw):
        return plan("Android", "fixture", items, complete=True, **kw)

    def test_numeric_order_and_three_actual_files(self):
        result = self.p([item(11), item(2), item(9), item(10)])
        self.assertEqual([a.build for a in result.retained], [9,10,11])
        self.assertEqual([a.build for a in result.retired], [2])
        self.assertFalse(result.compliant)

    def test_empty_and_small_inventory(self):
        for n in range(4):
            self.assertTrue(self.p([item(i+1) for i in range(n)]).compliant)
            self.assertEqual(self.p([item(i+1) for i in range(n)]).retired, ())

    def test_publication_and_readback(self):
        old = [item(n) for n in (3,4,5)]
        staged = item(6, file_id="", etag="")
        p = self.p(old, incoming=staged)
        self.assertEqual(p.retired, (old[0],))
        self.assertEqual(p.retained, (old[1], old[2], staged))
        self.assertEqual(recheck(p, old[::-1], complete=True), p)
        self.assertEqual(len(verify_final(p, old[1:]+[item(6)], complete=True)), 64)

    def test_unknown_nested_sidecars_and_receipts(self):
        for bad in (item(3, verified=False), item(3, name="nested/build.apk"),
                    item(3, name="../bad"), item(3, file_id=""),
                    item(3, build=True), item(3, product="other"),
                    item(3, etag=""), item(3, sha256="bad")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.p([bad])
        with self.assertRaises(ValueError):
            self.p([{"name":"unknown.sha256"}])
        with self.assertRaises(ValueError):
            plan("Android", "fixture", [], complete=False)

    def test_ambiguity(self):
        for bad in (item(3), item(4, name=item(3).name.upper()),
                    item(4, file_id=item(3).file_id), item(4, sha256=item(3).sha256)):
            with self.assertRaises(ValueError):
                self.p([item(3),bad])

    def test_protected_rollback(self):
        with self.assertRaises(ValueError):
            self.p([item(3, rollback_required=True),item(4),item(5)],
                   incoming=item(6,file_id="",etag=""))

    def test_incoming_must_be_new_distinct_and_staged(self):
        for bad in (item(6),item(4,file_id="",etag=""),
                    item(6,file_id="",etag="",sha256=item(5).sha256)):
            with self.assertRaises(ValueError):
                self.p([item(5)],incoming=bad)

    def test_drift_and_final_count(self):
        old=[item(n) for n in (3,4,5)]
        p=self.p(old,incoming=item(6,file_id="",etag=""))
        for changed in (old[:-1], [*old[:2],item(5,etag='"changed"')],old+[item(7)]):
            with self.assertRaises(ValueError):
                recheck(p,changed,complete=True)
        for final in (old+[item(6)],old[1:],old[1:]+[item(6,size=999)],
                      [item(4,etag='"changed"'),item(5),item(6)],
                      old[1:]+[item(6,file_id=old[0].file_id)]):
            with self.assertRaises(ValueError):
                verify_final(p,final,complete=True)

    def test_reconciliation_final(self):
        p=self.p([item(n) for n in (3,4,5,6)])
        self.assertEqual(len(verify_final(p,[item(n) for n in (4,5,6)],complete=True)),64)
        with self.assertRaises(ValueError):
            verify_final(p,[item(n) for n in (4,5,6)],complete=False)

    def test_bad_scope_and_bound(self):
        for platform, product in (([], "fixture"), ("Android", "../bad"), ("unknown", "fixture")):
            with self.assertRaises(ValueError):
                plan(platform, product, [], complete=True)
        with self.assertRaises(ValueError):
            self.p([item(n) for n in range(1,1026)])
        with self.assertRaises(ValueError):
            self.p([], incoming=item(6,file_id=None,etag=""))
