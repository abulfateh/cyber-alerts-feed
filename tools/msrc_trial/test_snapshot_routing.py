"""Exercise both triggers at the program boundary with an isolated cache."""
import json
from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

import shadow as s
from collect import instant, put, END


class RoutingTests(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.multiple(s, STATE=root / "state", OUT=root / "results"))
        self.enterContext(patch.dict(os.environ, {"FEED_SHA": "a"*40}, clear=True))
        self.enterContext(redirect_stdout(StringIO()))
        self.client = self.enterContext(patch.object(s, "Client"))
        self.scan = self.enterContext(patch.object(s.inc, "run", side_effect=self.complete))
        s.STATE.mkdir()
        self.cursor, self.ledger = s.STATE / "delta.json", s.STATE / "shadow.json"
        put(self.cursor, dict(cutoff=END, events=[]))
        put(self.ledger, {})
        self.start = instant("2026-12-18T10:30:00Z")
        self.finish = instant("2026-12-18T10:35:00Z")
        self.feed = {"items": [], "monitoring_health": {"checked_at": self.start}}
        self.published = root / "published" / "alerts.json"
        self.published.parent.mkdir()
        self.enterContext(patch.object(s, "Path", side_effect=lambda name: root / name))

    def complete(self, reader, cap, stamp):
        before = json.loads(self.cursor.read_text())["cutoff"]
        put(self.cursor, dict(cutoff=self.finish, events=[]))
        return dict(status="delta_checked", cutoff=self.finish, previous_cutoff=before,
                    known_keys=0, new_keys=0, live_seconds=0)

    def trigger(self, name):
        put(self.published, self.feed)
        os.environ["GITHUB_EVENT_NAME"] = name
        s.main()
        return json.loads((s.OUT/"comparison.json").read_text())

    def test_push_then_timer_uses_no_second_client(self):
        self.assertTrue(self.trigger("push")["interval_added"])
        files = [p.read_bytes() for p in (self.cursor, self.ledger)]
        os.environ["FEED_SHA"] = "c"*40
        os.environ["GITHUB_OUTPUT"] = str(s.OUT / "output")
        r = self.trigger("schedule")
        self.assertEqual((r["status"], r["network_reads"]), ("duplicate", 0))
        self.assertEqual((s.OUT/"output").read_text(), "unchanged=true\n")
        self.assertEqual(files, [p.read_bytes() for p in (self.cursor, self.ledger)])
        self.client.assert_called_once()
        self.scan.assert_called_once()

    def test_timer_then_push_including_delayed_old_event(self):
        self.trigger("schedule")
        self.assertEqual(self.trigger("push")["status"], "duplicate")
        self.feed["monitoring_health"]["checked_at"] = END
        self.assertEqual(self.trigger("push")["status"], "superseded")
        self.scan.assert_called_once()
        self.assertEqual(json.loads(self.ledger.read_text())["paired_through"], self.start)

    def test_same_time_correction_replaces_one_interval(self):
        self.trigger("push")
        self.feed["items"] = [dict(type="vulnerability", vendor="Microsoft",
                                   events=[dict(reported_at=self.start, cves=["CVE-2026-12345"])])]
        r = self.trigger("push")
        self.assertEqual((r["mode"], r["interval_added"]), ("recompare", False))
        history = json.loads(self.ledger.read_text())["history"]
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["published_ids"], 1)
        self.assertEqual(self.trigger("schedule")["status"], "duplicate")
        self.client.assert_called_once()

    def test_failed_scan_retried_on_same_feed(self):
        self.scan.side_effect = lambda *a: dict(status="incomplete")
        with self.assertRaises(SystemExit):
            self.trigger("push")
        self.assertEqual(json.loads(self.ledger.read_text()), {})
        self.scan.side_effect = self.complete
        self.assertTrue(self.trigger("schedule")["interval_added"])
        self.assertEqual(self.scan.call_count, 2)

    def test_later_snapshot_waits_for_older_batch(self):
        self.feed["monitoring_health"]["checked_at"] = instant("2026-12-18T11:30:00Z")
        with self.assertRaises(SystemExit):
            self.trigger("push")
        self.assertEqual(json.loads(self.ledger.read_text()), {})
        self.finish = instant("2026-12-18T11:40:00Z")
        self.assertTrue(self.trigger("schedule")["interval_added"])
        self.assertEqual(self.scan.call_count, 2)

    def test_legacy_and_pending(self):
        self.trigger("push")
        state = json.loads(self.ledger.read_text())
        del state["history"][-1]["feed_digest"]
        put(self.ledger, state)
        self.assertEqual(self.trigger("schedule")["mode"], "recompare")
        self.client.assert_called_once()
        (s.STATE / "in-flight.json").write_text("{}")
        self.scan.side_effect = lambda *a: dict(status="work_remaining")
        with self.assertRaises(SystemExit):
            self.trigger("schedule")
        self.assertEqual(self.client.call_count, 2)

    def test_bad_feed_and_corrected_input(self):
        self.trigger("push")
        saved = self.ledger.read_bytes()
        self.feed["items"] = [None]
        with self.assertRaises(SystemExit):
            self.trigger("push")
        self.assertEqual(saved, self.ledger.read_bytes())
        self.feed["monitoring_health"]["checked_at"] = "bad"
        with self.assertRaises(ValueError):
            self.trigger("schedule")
        self.assertEqual(saved, self.ledger.read_bytes())
        self.scan.assert_called_once()
