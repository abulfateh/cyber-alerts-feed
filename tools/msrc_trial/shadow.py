"""Independent, read-only MSRC run against a pinned public feed snapshot."""
import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path

import incremental as inc
from collect import END, OUT, START, STATE, digest, instant, put, utc
from shadow_compare import compare
from transport import Client, FetchError

LEDGER = "shadow.json"
BASE = instant((datetime.fromisoformat(START) - timedelta(microseconds=1)).isoformat())


class ParallelReader:
    """One bounded retry for a gateway error, never override a server cooldown."""
    def __init__(self, reader):
        self.reader = reader
        self.retries = 0
        self.last_source = None

    def get(self, url):
        self.last_source = next((kind for kind, src in inc.INDEXES.items() if src == url), "document")
        try:
            return self.reader.get(url)
        except FetchError as error:
            if self.retries or str(error) not in ("HTTP 502", "HTTP 504"):
                raise
            self.retries += 1
            print("Gateway retry after 15 seconds", self.last_source, str(error))
            time.sleep(15)
            return self.reader.get(url)


def results(feed, events, committed, previous, sha):
    """Only pair data up to the earlier verified time. Never infer the private job result."""
    lower = previous.get("paired_through", END)
    cumulative = compare(feed, events, BASE, committed)
    window = compare(feed, events, lower, committed)
    through = window["common_cutoff"]
    status = window["status"]
    age = None
    if through:
        age = round((datetime.fromisoformat(committed) - datetime.fromisoformat(through)).total_seconds())
        if through < lower:
            status = "older_feed"
        elif through == lower:
            status = "awaiting_feed"
        elif age > 5400:
            status = "stale_feed"
    result = dict(status=status, published_feed_sha=sha, last_scan=committed, lag_seconds=age,
                  public_window=window, cumulative=cumulative, production_coverage="unverified",
                  private_job_comparison="unavailable", historical_coverage="unverified")
    return result


def checkpoint(report, previous):
    if report["status"] != "compared" or report["cumulative"]["status"] != "compared":
        return previous
    now = report["public_window"]
    recent = dict(through=now["common_cutoff"], start=now["start"],
                  feed_sha=report["published_feed_sha"], published_ids=now["published_ids"],
                  candidate_ids=now["candidate_ids"], published_overlap=now["published_overlap"])
    return dict(paired_through=now["common_cutoff"], history=(previous.get("history", []) + [recent])[-48:])


def render(report, scan, ledger):
    w = report["public_window"]
    rows = ["### MSRC parallel check", "",
            "The main feed contains published alerts only. Differences require editorial review. "
            "Private monitoring coverage and older gaps are unverified.", "",
            "| Measurement | Result |", "|---|---|",
            f"| MSRC scan | {scan['status']} |",
            f"| MSRC UTC cutoff | {scan['cutoff']} |",
            f"| Index rows read | {sum(scan.get('index_rows', {}).values())} |",
            f"| New revision keys | {scan.get('new_keys', 'pending')} |",
            f"| Late revision keys | {scan.get('late_keys', 'pending')} |",
            f"| Network scan, seconds | {scan.get('live_seconds', 'pending')} |",
            f"| Public comparison | {report['status']} |",
            f"| Public feed UTC cutoff | {w['feed_checked_at']} |",
            f"| Compared through UTC | {ledger.get('paired_through', 'pending')} |"]
    if report['status'] == 'compared':
        rows.extend([f"| Window starts after UTC | {w['start']} |",
                     f"| Distinct candidate IDs | {w['candidate_ids']} |",
                     f"| Published MSRC IDs in the window | {w['published_ids']} |",
                     f"| Shared IDs in the window | {w['published_overlap']} |"])
    return "\n".join(rows)


def main():
    OUT.mkdir(exist_ok=True)
    feed_path = Path("published/alerts.json")
    sha = os.environ["FEED_SHA"]
    if not re.fullmatch("[a-f0-9]{40}", sha) or feed_path.is_symlink() or not feed_path.is_file():
        raise ValueError("missing pinned public snapshot")
    feed_bytes = feed_path.read_bytes()
    feed = json.loads(feed_bytes)
    state = STATE / "delta.json"
    ledger_path = STATE / LEDGER
    before = json.loads(state.read_text())
    previous = json.loads(ledger_path.read_text()) if ledger_path.exists() else {}
    reader = ParallelReader(Client(STATE, min_interval=1.5))
    scan = inc.run(reader, 200, instant(utc(time.time())))
    scan["gateway_retries"] = reader.retries
    if scan["status"] in ("incomplete", "cooldown"):
        scan["last_source"] = reader.last_source
    put(OUT / "incremental.json", scan)
    if scan["status"] != "delta_checked":
        print("SHADOW pending", scan["status"])
        raise SystemExit(1)
    saved = json.loads(state.read_text())
    if (before["cutoff"] != scan["previous_cutoff"] or saved["cutoff"] != scan["cutoff"]
            or len(saved["events"]) != scan["known_keys"]):
        raise ValueError("cursor continuity failed")
    report = results(feed, inc.restore(saved["events"]), saved["cutoff"], previous, sha)
    report["feed_digest"] = digest(feed_bytes)
    ledger = checkpoint(report, previous)
    if ledger != previous:
        put(ledger_path, ledger)
        if json.loads(ledger_path.read_text()) != ledger:
            raise ValueError("comparison ledger failed verification")
    put(OUT / "comparison.json", report)
    put(OUT / "history.json", ledger)
    print("SHADOW " + json.dumps(dict(status=report["status"], cutoff=scan["cutoff"],
          previous=scan["previous_cutoff"], through=ledger.get("paired_through"),
          new=scan["new_keys"], seconds=scan["live_seconds"], keys=scan["known_keys"],
          feed=sha, since=report["public_window"]["start"])))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(render(report, scan, ledger), file=out)
    if report["status"] not in ("compared", "awaiting_feed") or report["cumulative"]["status"] != "compared":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
