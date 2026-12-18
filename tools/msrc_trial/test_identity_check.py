import json
import unittest

from identity_check import reconcile

KEY = "CVE-2026-110259"
STAMP = "2026-12-17T14:13:22Z"


class HistoryCheck(unittest.TestCase):
    def setUp(self):
        dates = [f"2026-12-{i:02d}T14:13:22Z" for i in range(1, 10)] + [STAMP]
        self.rows = [dict(id=KEY, at=d, version=f"{i}.0")
                     for i, d in enumerate(dates, 1)]
        self.vex = [dict(number=str(i), date=d, legacy_version=str(i), summary="OMIT")
                    for i, d in enumerate(dates, 1)]
        self.vex[-1].update(legacy_version="1", date="2026-12-17T17:13:22+03:00")
        self.track = dict(id="msrc_" + KEY.lower(), revision_history=self.vex,
                          version="10", current_release_date=STAMP,
                          initial_release_date=dates[0])
        self.doc = {"document": {"tracking": self.track}, "vulnerabilities": [{"cve": KEY}]}

    def check(self):
        return reconcile(self.rows, self.doc, KEY, STAMP)

    def test_complete_native_history_preserves_legacy(self):
        self.vex.reverse()
        self.rows.reverse()
        self.rows.append(dict(id="CVE-2026-1234", at=STAMP, version="3.0"))
        decision = self.check()
        self.assertTrue(decision["resolved"])
        self.assertEqual(decision["canonical"], "10")
        self.assertEqual(decision["vex"][-1][1:], ["10", "1"])
        self.assertEqual(decision["cvrf"][-1][1], "10.0")
        self.assertNotIn("OMIT", json.dumps(decision))

    def test_documented_legacy_number(self):
        self.vex[-1].update(legacy_version="10", number="22")
        self.track["version"] = "22"
        self.assertEqual(self.check()["canonical"], "10")

    def test_unmatched_or_duplicate_time(self):
        self.vex[1]["date"] = self.vex[0]["date"]
        self.assertFalse(self.check()["resolved"])
        self.rows[1]["at"] = self.vex[0]["date"]
        self.assertFalse(self.check()["resolved"])

    def test_incomplete_history_even_if_both_skip_a_number(self):
        self.vex.pop(3)
        self.assertFalse(self.check()["resolved"])
        self.rows.pop(3)
        self.assertFalse(self.check()["resolved"])

    def test_earlier_disagreement(self):
        self.rows[5]["version"] = "6.10"
        self.assertFalse(self.check()["resolved"])

    def test_mismatched_tracking(self):
        for field, bad in (("version", "11"), ("id", "msrc_CVE-2026-1234"),
                           ("current_release_date", "2026-12-02T12:00:00Z"),
                           ("initial_release_date", "invalid")):
            with self.subTest(field=field):
                original = self.track[field]
                self.track[field] = bad
                self.assertFalse(self.check()["resolved"])
                self.track[field] = original

    def test_no_single_row_override(self):
        self.rows[:] = self.rows[-1:]
        self.vex[:] = self.vex[-1:]
        self.track["initial_release_date"] = STAMP
        self.assertIsNone(self.check()["canonical"])

    def test_conflicting_identity_and_invalid_fields(self):
        self.doc["vulnerabilities"].append({"cve": "CVE-2026-1234"})
        self.assertFalse(self.check()["resolved"])
        self.doc["vulnerabilities"].pop()
        self.vex[-1]["legacy_version"] = "OMIT"
        self.assertNotIn("OMIT", json.dumps(self.check()))
        self.assertFalse(self.check()["resolved"])


if __name__ == "__main__":
    unittest.main()
