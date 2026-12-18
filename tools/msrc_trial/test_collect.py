import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import collect as c
from test_monthly import XML, MONTH
from transport import Cooldown


FIRST = "2026-12-18T01:05:35Z"
LAST = "2026-12-18T01:28:23Z"
DOC = "2026/msrc_cve-2024-0001.json"


def fixture():
    index = {"value": [{"ID": MONTH, "InitialReleaseDate": "2024-04-01T00:00:00Z",
                        "CurrentReleaseDate": FIRST, "CvrfUrl": c.API + "cvrf/" + MONTH}]}
    body = {"document": {"tracking": {"id": "msrc_CVE-2024-0001", "version": "22",
            "current_release_date": LAST, "revision_history": [
                {"date": LAST, "number": "22", "legacy_version": "3"},
                {"date": FIRST, "number": "21", "legacy_version": "2"}]}}}
    return {c.INDEXES["updates"]: json.dumps(index).encode(),
            c.API + "cvrf/" + MONTH: XML.replace(b"2024-05-01T02:30:00+03:00", FIRST.encode()),
            c.INDEXES["vex"]: f'"{DOC}","2026-12-01T00:00:00Z"\n'.encode(),
            c.INDEXES["advisories"]: b'"2026/msrc_adv01.json","2026-12-02T00:00:00Z"\n',
            c.CSAF + "vex/" + DOC: json.dumps(body).encode()}


class Fake:
    def __init__(self):
        self.files = fixture()
        self.calls = []

    def get(self, url):
        self.calls.append(url)
        data = self.files[url]
        if isinstance(data, Exception):
            raise data
        return data


class TestCollector(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(c, STATE=root / "state", OUT=root / "output"))
        self.enterContext(patch.dict(c.os.environ, {}, clear=True))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_resume_without_repeating_success(self):
        first = Fake()
        a = c.run(first, 1)
        self.assertEqual((a["status"], a["verified_now"], a["outstanding"]), ("partial", 1, 1))
        second = Fake()
        b = c.run(second, 5)
        self.assertEqual(second.calls, [c.CSAF + "vex/" + DOC])
        self.assertEqual(b["restored"], 1)
        self.assertEqual(b["unique_revision_keys"], 2)
        self.assertEqual(b["evidence_rows"], 3)
        self.assertEqual(b["missing_index_timestamp"], 2)
        self.assertEqual(b["outstanding"], 0)
        # A tiny fixture cannot satisfy the live positive controls.
        self.assertEqual(b["status"], "partial")

    def test_early_cutoff_and_post_cutoff_document(self):
        client = Fake()
        client.files[c.INDEXES["vex"]] = f'{DOC},{LAST}\n'.encode()
        with patch.object(c, "END", c.instant("2026-12-18T01:15:00Z")):
            result = c.run(client, 8)
        self.assertEqual(result["unique_revision_keys"], 1)
        self.assertEqual(result["missing_index_timestamp"], 1)
        self.assertEqual(result["evidence_rows"], 2)

    def test_partial_input_cannot_close(self):
        client = Fake()
        client.files[c.API + "cvrf/" + MONTH] = XML[:-2]
        result = c.run(client, 5)
        self.assertEqual(result["monthly_missing"], [MONTH])
        self.assertEqual(result["status"], "partial")

    def test_stop_and_resume_mid_batch(self):
        client = Fake()
        client.files[c.CSAF + "vex/" + DOC] = Cooldown(1800000000)
        result = c.run(client, 3)
        self.assertEqual(result["reason"], "server_cooldown")
        self.assertEqual(result["outstanding"], 1)
        self.assertEqual(c.run(Fake(), 5)["restored"], 1)

    def test_no_loop_on_empty_legacy_file(self):
        client = Fake()
        client.files[c.API + "cvrf/" + MONTH] = XML[:-8]
        c.run(client, 5)
        c.run(client, 5)
        last = Fake()
        outcome = c.run(last, 5)
        self.assertEqual(last.calls, [])
        self.assertEqual(outcome["reason"], "unresolved_documents")
        self.assertEqual(outcome["outstanding"], 1)

    def test_priority(self):
        key = "vex/" + DOC
        self.assertLess(c.priority(key, {}, set(), {DOC}),
                        c.priority(key, {}, set(), set()))

    def test_conflict_keeps_both_versions_open(self):
        client = Fake()
        key = c.CSAF + "vex/" + DOC
        client.files[key] = client.files[key].replace(b'"legacy_version": "2"', b'"legacy_version": "7"')
        report = c.run(client, 4)
        self.assertEqual((report["version_conflicts"], report["status"]), (1, "partial"))

    def test_official_month_variants(self):
        for key in ["Dec-2026", "2018-FEB", "2017-May-B"]:
            body = fixture()[c.INDEXES["updates"]].replace(MONTH.encode(), key.encode())
            self.assertIn(key, c.parse_index("updates", body))

    def test_broken_or_paged_index(self):
        for body in (b'{"value":[]}', b'{"@odata.nextLink":"x","value":[]}'):
            with self.assertRaises(ValueError):
                c.parse_index("updates", body)
        with self.assertRaises(ValueError):
            c.parse_index("vex", b'../../x,"2026-01-01T02:00:00Z"')
