import json
import unittest

from shadow_compare import compare, LIMIT

START, END = "2026-12-18T01:00:00Z", "2026-12-18T02:00:00Z"
WHEN = "2026-12-18T04:30:00+03:00"
A, B, C, D = "CVE-2026-1111", "CVE-2026-2222", "ADV260002", "CVE-2026-4444"


def feed(*items, checked=WHEN):
    return {"monitoring_health": {"checked_at": checked}, "items": list(items)}


def alert(ids, when=WHEN, vendor="Microsoft", sources=None, kind="vulnerability"):
    return dict(type=kind, vendor=vendor, events=[
        dict(reported_at=when, source_date="2026-01-01", cves=ids, sources=sources)])


class ShadowCompare(unittest.TestCase):
    def test_common_window_id_only(self):
        events = {(A, WHEN, "1"): set(), (A, WHEN, "2"): set(), (B, WHEN, "3"): set(),
                  (C, START, "1"): set(), (D, END, "1"): set()}
        current = feed(alert(A, START), alert([B.lower(), {"cve": C}]), alert(B),
                       alert(D, END), alert(D, kind="news"))
        r = compare(current, events, START, END)
        self.assertEqual((r["status"], r["coverage"]), ("compared", "unverified"))
        self.assertEqual((r["candidate_ids"], r["candidate_revisions"]), (2, 3))
        self.assertEqual((r["archive_ids"], r["archive_overlap"]), (3, 2))
        self.assertEqual((r["published_ids"], r["published_overlap"]), (2, 1))
        self.assertEqual(r["review"]["publication_only"], [C])
        self.assertEqual(r["review"]["published_overlap"], [B])
        self.assertEqual(r["common_cutoff"], "2026-12-18T01:30:00.000000Z")

    def test_sources_and_legacy(self):
        path = "https://msrc.microsoft.com/update-guide/vulnerability/" + A
        current = feed(alert(None, vendor=None, sources=[{"url": path}]),
                       dict(alert([], vendor="Microsoft Corporation"), cves=B + ", " + C),
                       alert(D, vendor="Other", sources=["https://msrc.microsoft.com.example.com/" + D]),
                       alert(D, vendor="Other", sources=["https://[broken"]),
                       alert(D, vendor="Other", sources=["https://example.com/?url=" + path]))
        r = compare(current, {}, START, END)
        self.assertEqual(r["review"]["publication_only"], sorted([A, B, C]))

    def test_unusable_inputs_are_not_zero_counts(self):
        for bad in [None, {}, feed(checked="invalid"), feed(checked="2026-12-18")]:
            r = compare(bad, {}, START, END)
            self.assertEqual(r["status"], "invalid_input")
            self.assertIsNone(r["candidate_ids"])
        r = compare(feed(checked=START), {}, START, END)
        self.assertEqual(r["status"], "no_overlap")
        self.assertIsNone(r["published_overlap"])
        r = compare(feed(alert(A, "bad"), None), {(B, "bad", "1"): set()}, START, END)
        self.assertEqual((r["status"], r["malformed"]), ("partial_input", 3))

    def test_capped_public_ids_only(self):
        events = {(f"CVE-2026-{1000+i}", WHEN, "1"): {"secret"} for i in range(LIMIT+2)}
        r = compare(feed(alert("private words")), events, START, END)
        self.assertEqual((r["candidate_only"], r["truncated"]), (LIMIT+2, True))
        self.assertEqual(len(r["review"]["candidate_only"]), LIMIT)
        self.assertNotIn("secret", json.dumps(r))
        self.assertNotIn("private", json.dumps(r))
