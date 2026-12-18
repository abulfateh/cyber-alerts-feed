import json
import unittest

from monthly import parse_month


MONTH = "2024-Apr"
XML = b"""<cvrf:cvrfdoc xmlns:cvrf="urn:cvrf" xmlns:vuln="urn:vulnerability">
 <cvrf:DocumentTracking>
  <cvrf:Identification><cvrf:ID>2024-Apr</cvrf:ID></cvrf:Identification>
  <cvrf:RevisionHistory><cvrf:Revision/></cvrf:RevisionHistory>
 </cvrf:DocumentTracking>
 <vuln:Vulnerability>
  <vuln:CVE>CVE-2024-0001</vuln:CVE>
  <vuln:RevisionHistory>
   <cvrf:Revision><cvrf:Number>2.0</cvrf:Number>
    <cvrf:Date>2024-05-01T02:30:00+03:00</cvrf:Date></cvrf:Revision>
   <cvrf:Revision><cvrf:Number>1.0</cvrf:Number>
    <cvrf:Date>2024-04-03T09:02:00</cvrf:Date></cvrf:Revision>
  </vuln:RevisionHistory>
 </vuln:Vulnerability>
</cvrf:cvrfdoc>"""


class MonthlyTests(unittest.TestCase):
    def test_all_item_revisions_in_source_order(self):
        count, revisions = parse_month(XML, MONTH)
        self.assertEqual(count, 1)
        self.assertEqual(revisions, [
            {"id": "CVE-2024-0001", "version": "2.0", "at": "2024-04-30T23:30:00Z"},
            {"id": "CVE-2024-0001", "version": "1.0", "at": "2024-04-03T09:02:00Z"},
        ])

    def test_invalid_or_partial_xml(self):
        for body in [XML[:-1], XML + b"<extra/>", XML.replace(b"2024-Apr", b"2024-May"),
                     XML.replace(b"CVE-2024-0001", b""), XML.replace(b"2024-04", b"2024-13"),
                     XML.replace(b"vuln:RevisionHistory", b"vuln:MissingHistory"),
                     XML.replace(b"1.0", b""), b"<html/>", b""]:
            with self.subTest(size=len(body)), self.assertRaises(ValueError):
                parse_month(body, MONTH)

    def test_json_metadata_and_missing_history(self):
        item = {"CVE": "ADV123456", "RevisionHistory": [
            {"Date": "2024-04-01T09:00:00.123Z", "Number": "1.1"}]}
        doc = {"DocumentTracking": {"Identification": {"ID": {"Value": MONTH}}},
               "Vulnerability": [item, item]}
        raw = json.dumps(doc).encode()
        count, revisions = parse_month(raw, MONTH)
        self.assertEqual((count, len(revisions)), (2, 2))
        self.assertEqual(revisions[0]["at"], "2024-04-01T09:00:00.123000Z")
        with self.assertRaises(ValueError):
            parse_month(raw[:-2], MONTH)
        with self.assertRaises(ValueError):
            parse_month(raw, "2024-May")
        item["RevisionHistory"] = []
        with self.assertRaises(ValueError):
            parse_month(json.dumps(doc).encode(), MONTH)
