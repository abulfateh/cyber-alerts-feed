import json
import unittest
from pathlib import Path
from contextlib import ExitStack
from tempfile import TemporaryDirectory
from unittest.mock import patch

import incremental as inc
from collect import API, CSAF, END, INDEXES, instant, parse_index, put
from test_collect import Fake, DOC, FIRST, LAST, MONTH
from transport import Cooldown

SPLIT = instant("2026-12-18T01:15:00Z")


class Incremental(unittest.TestCase):
    def setUp(self):
        self.client = Fake()
        self.index = {k: parse_index(k, self.client.files[v]) for k,v in INDEXES.items()}

    def test_stale_signal_and_exact_time(self):
        base = self.index
        delta = self.index["vex"].copy()
        delta[DOC] = instant("2026-11-30T03:05:00Z")
        picked, removed = inc.choose(base, dict(base, vex=delta), END)
        self.assertEqual(picked, {"vex/" + DOC})
        self.assertFalse(removed)
        self.assertFalse(inc.choose(base, base, END)[0])
        self.assertEqual(inc.choose(base, {**base,"vex":{}}, END)[1], ["vex/" + DOC])

    def test_late_signal_and_historical_path(self):
        base = self.index
        selected, _ = inc.choose(base, base, SPLIT)
        self.assertEqual(selected, {"cvrf/" + MONTH})
        self.assertIn("vex/" + DOC, inc.related(base, {"CVE-2024-0001"}))
        base["vex"][DOC] = instant(LAST)
        self.assertIn("vex/" + DOC, inc.choose(base, base, SPLIT)[0])

    def test_canonical_values_preserve_provenance(self):
        a = ["CVE-2024-0001", instant(FIRST), "1", "1", "10"]
        b = ["CVE-2024-0001", instant(FIRST), "10", "10.0", "10.0"]
        records = {"source1": dict(matches=[a]), "source2": dict(matches=[b])}
        old = inc.evidence(records, {}, END)
        self.assertTrue(inc.conflicts(old))
        alias = {("source1", a[0], a[1], "1", "10"): "10"}
        merged = inc.evidence(records, alias, END)
        self.assertEqual(len(merged), 1)
        self.assertEqual(len(next(iter(merged.values()))), 2)
        self.assertEqual(inc.merge(merged, merged), inc.restore(inc.serialize(merged)))

    def test_delta_and_retry(self):
        with ExitStack() as stack:
            tmp = Path(stack.enter_context(TemporaryDirectory()))
            stack.enter_context(patch.multiple(inc, STATE=tmp, OUT=tmp))
            stack.enter_context(patch.object(inc, "baseline", return_value=({"failed":{}}, self.index, {}, "snapshot")))
            stack.enter_context(patch.object(inc, "replay", return_value=dict(expected_new=1, same_evidence=True,
                missing_documents=0, identical_retry=True, missed=0, extra=0, version_conflicts=0)))
            put(tmp / "audit.json", dict(snapshot="snapshot", documents={}, version_reviews=[]))
            cutoff = instant("2026-12-18T12:00:00Z")
            self.client.files[INDEXES["vex"]] = f"{DOC},2026-12-18T11:55:00Z\n".encode()
            key = CSAF + "vex/" + DOC
            self.client.files[key] = Cooldown(1900000000)
            self.assertEqual(inc.run(self.client, 3, cutoff)["status"], "cooldown")
            self.assertFalse((tmp / "delta.json").exists())
            self.client.files[key] = Fake().files[key]
            with patch.object(inc, "OUT", tmp / "results"):
                inc.OUT.mkdir()
                self.assertEqual(inc.run(self.client, 3, cutoff)["status"], "unresolved_delta")
                self.assertFalse((tmp / "delta.json").exists())
                self.client.files[key] = self.client.files[key].replace(LAST.encode(), b"2026-12-18T11:55:00Z")
                complete = inc.run(self.client, 3, cutoff)
                self.assertEqual(complete["status"], "delta_checked")
                self.assertEqual(complete["new_keys"], 2)
                self.assertEqual(complete["late_keys"], 1)
                again = inc.run(self.client, 3, cutoff)
                self.assertEqual(again["new_keys"], 0)
                self.assertEqual(again["known_keys"], 2)
                state = (tmp / "delta.json").read_bytes()
                self.client.files[INDEXES["vex"]] = b'wrong'
                self.assertEqual(inc.run(self.client, 3, cutoff)["status"], "incomplete")
                self.assertEqual((tmp / "delta.json").read_bytes(), state)

    def test_command_entry(self):
        with TemporaryDirectory() as root, patch.dict(inc.os.environ, {}, clear=True):
            file = Path(root) / "request.txt"
            file.write_text("incremental\n5\ntest\n")
            with patch.multiple(inc, __file__=str(Path(root) / "incremental.py"), OUT=Path(root)), \
                    patch.object(inc, "Client"), patch.object(inc, "run", return_value={"status": "delta_checked"}), \
                    patch("builtins.print"):
                inc.main()
                self.assertEqual(json.loads((Path(root) / "incremental.json").read_text())["status"], "delta_checked")
