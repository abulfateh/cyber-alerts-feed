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

    def test_live_control_only_changes_a_copy(self):
        related_key = "vex/" + DOC
        docs = {p: inc.read_document(self.client, p, END)
                for p in ("cvrf/" + MONTH, related_key)}
        self.client.calls.clear()
        reference = inc.evidence(docs, {}, END)
        target = ("CVE-2024-0001", instant(FIRST), "2")
        old = inc.serialize(reference)
        got = inc.recovery_control(self.client, self.index, reference, docs, {}, target, MONTH)
        self.assertTrue(got["passed"])
        self.assertEqual(self.client.calls, [API + "cvrf/" + MONTH, CSAF + related_key])
        self.assertEqual(inc.serialize(reference), old)
        self.assertIn(MONTH, self.index["updates"])
        self.client.files[CSAF + related_key] = self.client.files[CSAF + related_key].replace(
            FIRST.encode(), b"2026-12-18T01:05:36Z")
        self.assertFalse(inc.recovery_control(self.client, self.index, reference, docs, {}, target, MONTH)["passed"])

    def test_frozen_batch_and_next_live_read(self):
        with TemporaryDirectory() as root, ExitStack() as stack:
            tmp = Path(root)
            output = tmp / "results"
            output.mkdir()
            stack.enter_context(patch.multiple(inc, STATE=tmp, OUT=output))
            before = dict(self.index, updates={})
            stack.enter_context(patch.object(inc, "baseline", return_value=({"failed":{}}, before, {}, "base")))
            stack.enter_context(patch.object(inc, "replay", return_value=dict(expected_new=1, same_evidence=True,
                missing_documents=0, identical_retry=True, missed=0, extra=0, version_conflicts=0)))
            put(tmp / "audit.json", dict(snapshot="base", documents={}, version_reviews=[]))
            cutoff = instant("2026-12-18T12:00:00Z")
            later = instant("2026-12-18T12:05:00Z")
            first = inc.run(self.client, 1, cutoff)
            self.assertEqual(first["status"], "work_remaining")
            self.assertEqual(first["documents_read"], 1)
            self.assertFalse((tmp / "delta.json").exists())
            self.assertEqual(json.loads((output / "pending.json").read_text()), ["vex/" + DOC])
            self.client.calls.clear()
            last = inc.run(self.client, 1, later)
            self.assertEqual(self.client.calls, [CSAF + "vex/" + DOC])
            self.assertEqual(last["documents_restored"], 1)
            self.assertEqual(last["status"], "delta_checked")
            self.assertEqual(last["cutoff"], cutoff)
            self.assertEqual(last["new_keys"], 2)
            self.assertFalse((tmp / "in-flight.json").exists())
            self.client.calls.clear()
            again = inc.run(self.client, 1, later)
            self.assertEqual(self.client.calls, list(INDEXES.values()))
            self.assertEqual(again["previous_cutoff"], cutoff)
            self.assertEqual(again["new_keys"], 0)
            self.assertEqual(again["cutoff"], later)

    def test_cached_replay_resumes_whole_scope(self):
        docs = {p: inc.read_document(self.client, p, END)
                for p in ("cvrf/" + MONTH, "vex/" + DOC)}
        r = inc.replay(self.index, docs, {}, SPLIT, END, cap=1)
        self.assertEqual(r["batches"], 2)
        self.assertEqual(r["detected_new"], 1)
        self.assertTrue(inc.validate_replay(r))
        del docs["vex/" + DOC]
        self.assertFalse(inc.validate_replay(inc.replay(self.index, docs, {}, SPLIT, END, cap=1)))
