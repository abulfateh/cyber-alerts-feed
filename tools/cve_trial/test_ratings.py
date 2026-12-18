import unittest

from ratings import rate


def example(*metrics, adp=None):
    return rate({"containers": {"cna": {"metrics": list(metrics)}, "adp": adp}})


class RatingsTest(unittest.TestCase):
    def test_node(self):
        actual = rate({"containers": {"cna": {
            "affected": [{"vendor": "nodejs", "product": "node"}],
            "metrics": [{"cvssV3_0": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}})
        self.assertEqual(actual, dict(level="CRITICAL", score=9.8, source="CNA:cvssV3_0",
                                      vendor="nodejs", product="node", conflict=False))

    def test_modern_bands(self):
        for version in ("cvssV3_0", "cvssV3_1", "cvssV4_0"):
            for score, level in ((0, "NONE"), (0.1, "LOW"), (4, "MEDIUM"), (6.9, "MEDIUM"),
                                 ("7.0", "HIGH"), (8.9, "HIGH"), (9, "CRITICAL"), (10, "CRITICAL")):
                self.assertEqual(example({version: {"baseScore": score}})["level"], level)
        self.assertEqual(example({"cvssV2_0": {"baseScore": 10}})["level"], "HIGH")

    def test_conflicting_sources(self):
        r = example({"cvssV3_1": {"baseScore": 8.2}}, adp=[
            None, {"metrics": [{"cvssV4_0": {"baseScore": 9.6}}]}])
        self.assertTrue(r["conflict"])
        self.assertEqual((r["score"], r["level"], r["source"]), (9.6, "CRITICAL", "ADP:cvssV4_0"))
        r = example({"cvssV3_1": {"baseScore": 4.0, "baseSeverity": "HIGH"}})
        self.assertEqual((r["score"], r["level"], r["conflict"]), (None, "HIGH", True))

    def test_labels(self):
        for label, target in (("important", "HIGH"), (" Moderate ", "MEDIUM"), ("high", "HIGH")):
            r = example({"other": {"type": "vendor severity", "content": {"value": label}}})
            self.assertEqual((r["level"], r["score"]), (target, None))
        self.assertEqual(example({"other": {"content": {"severity": "Critical"}}})["level"], "CRITICAL")

    def test_unrated(self):
        for score in (None, True, "11", "nan", float("inf"), "0.123", -1, [], {}):
            r = example({"cvssV3_1": {"baseScore": score}}, None,
                        {"other": {"type": "ssvc", "content": {"text": "High"}}})
            self.assertEqual((r["level"], r["score"]), ("UNKNOWN", None))
        self.assertEqual(rate({})["level"], "UNKNOWN")
