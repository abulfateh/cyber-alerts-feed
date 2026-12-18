import unittest
from shadow import results, checkpoint
from collect import END, instant


class ShadowTests(unittest.TestCase):
    def test_distinct_snapshots_only(self):
        current = "2026-12-18T12:18:01Z"
        feed = dict(items=[], monitoring_health={"checked_at": "2026-12-18T11:33:00Z"})
        result = results(feed, {}, current, {}, "a"*40)
        self.assertEqual(result["status"], "compared")
        self.assertEqual(result["public_window"]["start"], END)
        ledger = checkpoint(result, {})
        again = results(feed, {}, current, ledger, "a"*40)
        self.assertEqual(again["status"], "awaiting_feed")
        self.assertEqual(checkpoint(again, ledger), ledger)
        feed["monitoring_health"]["checked_at"] = "2026-12-18T11:32:00Z"
        old = results(feed, {}, current, ledger, "b"*40)
        self.assertEqual(old["status"], "older_feed")
        self.assertEqual(checkpoint(old, ledger), ledger)
        feed["monitoring_health"]["checked_at"] = "2026-12-18T12:35:00Z"
        later = results(feed, {}, current, ledger, "b"*40)
        self.assertEqual(later["public_window"]["start"], ledger["paired_through"])
        self.assertEqual(checkpoint(later, ledger)["paired_through"], instant(current))

    def test_stale_and_bad_snapshots(self):
        for checked, reason in [("2026-12-18T10:00:00Z", "stale_feed"), ("bad", "invalid_input")]:
            r = results(dict(items=[], monitoring_health={"checked_at":checked}), {},
                        "2026-12-18T12:18:00Z", {}, "a"*40)
            self.assertEqual(r["status"], reason)
            self.assertEqual(checkpoint(r, {}), {})
