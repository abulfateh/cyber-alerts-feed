import json
import unittest

from empty_check import inspect_empty


MID = "2011-Nov"
RAW = b"""<c:cvrfdoc xmlns:c="urn:cvrf">
  <c:DocumentTracking>
    <c:Identification><c:ID>2011-Nov</c:ID></c:Identification>
    <c:InitialReleaseDate>2011-11-02T00:00:00</c:InitialReleaseDate>
    <c:CurrentReleaseDate>1753-01-01T00:00:00</c:CurrentReleaseDate>
    <c:RevisionHistory><c:Revision><c:Date>2011-11-02T00:00:00</c:Date></c:Revision></c:RevisionHistory>
  </c:DocumentTracking>
</c:cvrfdoc>"""
JSON = json.dumps(dict(Vulnerability=[], DocumentTracking=dict(
    Identification={"ID": {"Value": MID}},
    InitialReleaseDate="2011-11-02T00:00:00Z",
    CurrentReleaseDate="1753-01-01T00:00:00.000Z",
    RevisionHistory=[{"Date": "2011-11-02T03:00:00+03:00"}]))).encode()


class EmptyCheckTests(unittest.TestCase):
    def test_anomalous_empty_has_no_historical_claim(self):
        result = inspect_empty(RAW, JSON, MID)
        self.assertTrue(result["confirmed_empty"])
        self.assertTrue(result["date_anomaly"])
        self.assertTrue(result["history_unverified"])
        self.assertEqual((result["xml_items"], result["json_items"]), (0, 0))
        self.assertEqual(result["xml"], result["json"])

    def test_consistent_dates(self):
        swap = lambda b: b.replace(b"1753-01-01", b"2011-11-02")
        result = inspect_empty(swap(RAW), swap(JSON), MID)
        self.assertEqual(result["reason"], "empty_payloads")
        self.assertFalse(result["date_anomaly"])

    def test_inconclusive_or_nonempty(self):
        doc = json.loads(JSON)
        for items in (None, False, {}, "[]", [{}]):
            data = json.dumps(dict(doc, Vulnerability=items)).encode()
            self.assertFalse(inspect_empty(RAW, data, MID)["confirmed_empty"])
        del doc["Vulnerability"]
        self.assertEqual(inspect_empty(RAW, json.dumps(doc).encode(), MID)["reason"],
                         "no_explicit_json_array")
        extra = RAW.replace(b"</c:cvrfdoc>", b"<c:Vulnerability/></c:cvrfdoc>")
        self.assertEqual(inspect_empty(extra, JSON, MID)["reason"], "nonempty")

    def test_reject_mismatch_or_truncation(self):
        for xml, payload in [(RAW[:-1], JSON), (RAW, JSON[:-2]), (b"<html/>", JSON),
                             (RAW + b"<extra/>", JSON), (RAW, b'{"Vulnerability": [],' + JSON[1:]),
                             (RAW, JSON.replace(b"2011-Nov", b"2007-Apr")),
                             (RAW, JSON.replace(b"1753", b"1601")),
                             (RAW.replace(b"2011-11", b"2011-14"), JSON)]:
            self.assertFalse(inspect_empty(xml, payload, MID)["confirmed_empty"])
