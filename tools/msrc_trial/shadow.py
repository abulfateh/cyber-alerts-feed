"""Independent, read-only MSRC run against a pinned public feed snapshot."""
import json
import os
import re
import time
from datetime import datetime, timedelta
from pathlib import Path

import incremental as inc
from collect import END, OUT, START, STATE, digest, instant, put, utc
from shadow_compare import compare, _time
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
    if report.get("feed_digest"):
        recent.update(feed_digest=report["feed_digest"], scan_cutoff=report["last_scan"])
    return dict(paired_through=now["common_cutoff"], history=(previous.get("history", []) + [recent])[-48:])


def route(checked, fingerprint, ledger, cursor, pending):
    """Only a fully paired snapshot can suppress a new request to Microsoft."""
    through = ledger.get("paired_through")
    if not through:
        return "scan"
    if checked < through:
        return "superseded"
    rows = ledger.get("history", [])
    if checked > through or pending or not rows:
        return "scan"
    last = rows[-1]
    if last["through"] != through or cursor["cutoff"] < through:
        raise ValueError("inconsistent comparison boundary")
    # Legacy ledger entries lack the content digest. Recheck their public side once.
    if last.get("feed_digest") != fingerprint or last.get("scan_cutoff") != cursor["cutoff"]:
        return "recompare"
    return "duplicate"


def skip(mode, checked, fingerprint, previous, trigger, sha):
    record = dict(status=mode, trigger=trigger, published_feed_sha=sha, feed_digest=fingerprint,
                  checked_at=checked, through=previous["paired_through"], network_reads=0,
                  interval_added=False, production_coverage="unverified")
    put(OUT / "comparison.json", record)
    put(OUT / "history.json", previous)
    print("SHADOW", json.dumps(record, sort_keys=True))
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print("unchanged=true", file=output)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print("### MSRC parallel check", file=summary)
            print(f"Skipped {mode} snapshot at {checked}. No Microsoft requests or new interval.", file=summary)


def render(report, scan, ledger):
    w = report["public_window"]
    rows = ["### MSRC parallel check", "",
            "The main feed contains published alerts only. Differences require editorial review. "
            "Private monitoring coverage and older gaps are unverified.", "",
            "| Measurement | Result |", "|---|---|",
            f"| Trigger | {report['trigger']} |",
            f"| Mode | {report['mode']} |",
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
    health = feed.get("monitoring_health") if isinstance(feed, dict) else None
    checked = _time(health.get("checked_at")) if isinstance(health, dict) else None
    if not checked or not isinstance(feed.get("items"), list):
        raise ValueError("invalid public feed metadata")
    trigger = os.environ.get("GITHUB_EVENT_NAME", "local")
    fingerprint = digest(feed_bytes)
    mode = route(checked, fingerprint, previous, before, (STATE / "in-flight.json").exists())
    if mode in ("duplicate", "superseded"):
        skip(mode, checked, fingerprint, previous, trigger, sha)
        return
    base = previous
    if mode == "recompare":
        # Revisit the last closed interval using cached MSRC evidence on a corrected feed.
        last = previous["history"][-1]
        base = dict(paired_through=last["start"], history=previous["history"][:-1])
        saved = before
        scan = dict(status="cached_evidence", cutoff=saved["cutoff"], live_seconds=0,
                    indexes_read=0, documents_read=0, known_keys=len(saved["events"]))
    else:
        reader = ParallelReader(Client(STATE, min_interval=1.5))
        scan = inc.run(reader, 200, instant(utc(time.time())))
        scan["gateway_retries"] = reader.retries
        if scan["status"] in ("incomplete", "cooldown"):
            scan["last_source"] = reader.last_source
    scan.update(trigger=trigger, mode=mode, feed_checked_at=checked)
    put(OUT / "incremental.json", scan)
    if mode == "scan":
        if scan["status"] != "delta_checked":
            print("SHADOW pending", scan["status"])
            raise SystemExit(1)
        saved = json.loads(state.read_text())
        if (before["cutoff"] != scan["previous_cutoff"] or saved["cutoff"] != scan["cutoff"]
                or len(saved["events"]) != scan["known_keys"]):
            raise ValueError("cursor continuity failed")
    report = results(feed, inc.restore(saved["events"]), saved["cutoff"], base, sha)
    report.update(feed_digest=fingerprint, trigger=trigger, mode=mode)
    # Do not certify a newer feed when the scan only finished an older pending batch.
    if saved["cutoff"] < checked:
        report["status"] = "pending_newer_snapshot"
    ledger = checkpoint(report, base) if (report["status"] == "compared" and
             report["cumulative"]["status"] == "compared") else previous
    report["interval_added"] = mode == "scan" and ledger != previous
    put(OUT / "comparison.json", report)
    put(OUT / "history.json", ledger)
    if ledger != previous:
        put(ledger_path, ledger)
        if json.loads(ledger_path.read_text()) != ledger:
            raise ValueError("comparison ledger failed verification")
    print("SHADOW " + json.dumps(dict(status=report["status"], cutoff=scan["cutoff"],
          previous=scan.get("previous_cutoff"), through=ledger.get("paired_through"),
          new=scan.get("new_keys"), seconds=scan["live_seconds"], keys=scan["known_keys"],
          feed=sha, since=report["public_window"]["start"], trigger=trigger, mode=mode,
          interval_added=report["interval_added"])))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(render(report, scan, ledger), file=out)
    if report["status"] not in ("compared", "awaiting_feed") or report["cumulative"]["status"] != "compared":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
