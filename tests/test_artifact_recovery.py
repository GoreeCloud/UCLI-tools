import unittest
from dataclasses import replace

from ucli.artifact_recovery import PendingState, classify_pending
from ucli.artifact_retention import Artifact, plan


def item(build, staged=False):
    return Artifact("Android", "fixture", f"build{build}.apk", build, build,
                    f"{build:064x}", "" if staged else f"id-{build}",
                    "" if staged else f'"version-{build}"', True)


class PendingRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.old = [item(n) for n in (2, 3, 4, 5)]
        self.intent = plan("Android", "fixture", self.old, complete=True,
                           incoming=item(6, staged=True))

    def check(self, rows, complete=True):
        return classify_pending(self.intent, self.old, rows, complete=complete)

    def test_original_inventory_is_not_final(self):
        self.assertEqual(self.check(self.old[::-1]), PendingState.ORIGINAL_INVENTORY)

    def test_retirement_prefixes(self):
        for count in (1, 2):
            self.assertEqual(self.check(self.old[count:]), PendingState.RETIREMENT_PREFIX)

    def test_exact_final_readback(self):
        self.assertEqual(self.check(self.old[2:] + [item(6)]), PendingState.EXACT_FINAL_INVENTORY)

    def test_wrong_order_or_changed_receipt_diverged(self):
        self.assertEqual(self.check([self.old[0], *self.old[2:]]), PendingState.DIVERGED)
        changed = replace(item(6), etag='"new"', size=999)
        self.assertEqual(self.check(self.old[2:] + [changed]), PendingState.DIVERGED)

    def test_incomplete_or_wrong_original_rejected(self):
        with self.assertRaises(ValueError):
            self.check(self.old, complete=False)
        with self.assertRaises(ValueError):
            classify_pending(self.intent, self.old[1:], self.old, complete=True)
