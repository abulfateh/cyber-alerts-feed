from unittest import TestCase

from feed_join import build_index


A, B, C = "CVE-2026-143945", "CVE-2026-1000", "CVE-2026-10001"
FIRST, LAST = "2026-12-17T16:34:00Z", "2026-12-18T16:34:10.918000Z"


class FeedIndex(TestCase):
    def test_legacy_item_and_structured_events(self):
        index, mentions = build_index({"items": [
            {"id": "z", "cves": [A.lower(), A], "updated_at": FIRST, "events": [{}]},
            {"id": "a", "events": [
                {"cves": [A], "reported_at": "2026-12-18T19:34:10.918+03:00"},
                {"cves": [A], "reported_at": FIRST},
                {"kev": [{"cve": B}], "reported_at": "bad"},
                {"cve_assessments": [{"cve": C}], "reported_at": "2026-12-18"},
            ]},
        ]})
        self.assertEqual(index[A], {"items": ["a", "z"], "last_at": LAST})
        self.assertIsNone(index[B]["last_at"])
        self.assertIsNone(index[C]["last_at"])
        self.assertFalse(mentions)

    def test_group_update_does_not_refresh_unrelated_ids(self):
        idx, _ = build_index({"items": [
            {"id": "bundle", "cves": [A, B, C], "first_reported_at": FIRST, "updated_at": LAST,
             "events": [{"cves": [A], "reported_at": LAST}, {"cve": B, "reported_at": FIRST}]},
        ]})
        self.assertEqual([idx[x]["last_at"] for x in (A, B, C)], [LAST, FIRST, FIRST])

    def test_mentions_do_not_suppress_review(self):
        idx, mentions = build_index({"items": [
            {"id": "item", "cves": [C.lower(), "see " + A], "title": A + " referenced",
             "events": [{"related_cves": [B], "summary": "xCVE-2026-9999 " + C}]},
            {"id": "news", "type": "Cyber News", "cves": [B]},
        ]})
        self.assertEqual(set(idx), {C})
        self.assertEqual(mentions, {A, B})

    def test_missing_archive_never_counts_as_clean_input(self):
        for feed in ({}, {"items": [{}]}, {"items": [{"id": "x", "events": "wrong"}]}):
            with self.assertRaises(ValueError):
                build_index(feed)
