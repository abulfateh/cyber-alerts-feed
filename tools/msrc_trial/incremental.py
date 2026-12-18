"""Experimental MSRC delta ingestion, independent of production and the frozen scan."""
import json
import os
import time
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta

from audit import baseline
from collect import (API, CSAF, START, END, INDEXES, FEEDS, STATE, OUT, doc_id,
                     digest, history, instant, parse_index, put, utc)
from transport import Client, Cooldown, FetchError

OVERLAP = timedelta(hours=1)


def floor(watermark):
    return max(START, instant((datetime.fromisoformat(watermark) - OVERLAP).isoformat()))


def choose(previous, current, watermark):
    """Compare all rows, including new paths carrying old dates and backdated changes."""
    lo = floor(watermark)
    removed, selected = [], set()
    for kind, entries in current.items():
        old = previous[kind]
        prefix = "cvrf" if kind == "updates" else kind
        removed.extend(prefix + "/" + path for path in old.keys() - entries.keys())
        for path, value in entries.items():
            dates = value if kind == "updates" else [value]
            # Include entries revised after cutoff to inspect their earlier history.
            if old.get(path) != value or max(dates) >= lo:
                selected.add(prefix + "/" + path)
    return selected, sorted(removed)


def related(index, ids):
    return {kind + "/" + path for kind in FEEDS for path in index[kind] if doc_id(path) in ids}


def url_for(key):
    kind, path = key.split("/", 1)
    return API + "cvrf/" + path if kind == "cvrf" else CSAF + key


def evidence(records, aliases, until):
    """Group equivalent versions only under the reviewed, source-specific mapping."""
    result = defaultdict(set)
    for src, record in records.items():
        for key, at, ver, raw, native in record["matches"]:
            if at <= until:
                canonical = aliases.get((src, key, at, raw, native), ver)
                result[key, at, canonical].add((src, raw, native))
    return result


def merge(old, fresh):
    result = defaultdict(set, {k: set(v) for k, v in old.items()})
    for k, v in fresh.items():
        result[k].update(v)
    return result


def serialize(events):
    return [[*key, sorted(group)] for key, group in sorted(events.items())]


def restore(data):
    return {(k, t, v): {tuple(p) for p in sources} for k, t, v, sources in data}


def conflicts(events):
    versions = defaultdict(set)
    for key, at, ver in events:
        versions[key, at].add(ver)
    return [list(k) for k, v in versions.items() if len(v) > 1]


def aliases_from(audit, docs):
    aliases = {}
    for entry in audit["version_reviews"]:
        if not entry["resolved"]:
            continue
        for src in entry["sources"]:
            for key, at, _, raw, native in docs[src]["matches"]:
                if (key, at) == (entry["id"], entry["at"]):
                    aliases[src, key, at, raw, native] = entry["canonical"]
    return aliases


def metadata_only(review):
    """No readable vulnerability rows, anomalous document dates, no claim about history."""
    x = review.get("xml") or {}
    return (review.get("reason") in ("no_explicit_json_array", "empty_anomalous_dates")
            and review.get("xml_items") == 0 and review.get("json_items") in (None, 0)
            and x == review.get("json") and x.get("id_matches") and x.get("sentinel")
            and x["first"] == review["index_dates"][0] and review["index_dates"][1] < x["first"]
            and bool(review.get("xml_sha")) and bool(review.get("json_sha")))


def drain(index, selected, retrieved, known, watermark, aliases, cutoff, read, cap, deadline):
    """Read each path once across bounded batches, then expand by related IDs."""
    lower = floor(watermark)
    budget = cap
    while True:
        ids = {k for k, t, v in evidence(retrieved, aliases, cutoff)
               if t >= lower or (k, t, v) not in known}
        if ids:
            selected.update(related(index, ids))
        pending = sorted(selected - retrieved.keys())
        if not pending:
            return True
        if not budget or time.monotonic() >= deadline:
            return False
        for key in pending[:budget]:
            if time.monotonic() >= deadline:
                return False
            retrieved[key] = read(key)
            budget -= 1


def read_document(client, key, cutoff):
    kind, path = key.split("/", 1)
    return history(kind, path, client.get(url_for(key)), start=START, end=cutoff)


def recovery_control(client, frozen, reference, docs, aliases, target, month):
    """Withhold one event and one index path in memory. Use fresh network evidence only."""
    begin = time.monotonic()
    prior = {k: v for k, v in reference.items() if k != target}
    before = dict(frozen, updates=dict(frozen["updates"]))
    del before["updates"][month]
    selected, removed = choose(before, frozen, END)
    if target not in reference or removed or selected != {"cvrf/" + month}:
        raise ValueError("unexpected control inputs")
    obtained = {}
    success = drain(frozen, selected, obtained, prior, END, aliases, END,
                    lambda key: read_document(client, key, END), 2, begin + 120)
    fresh = evidence(obtained, aliases, END)
    merged = merge(prior, fresh)
    names = sorted(obtained)
    checks = dict(complete=success, same_evidence=merged == reference,
                  one_recovered=set(merged) - prior.keys() == {target},
                  both_sources=len(obtained) == 2 and len(fresh.get(target, set())) == 2,
                  identical_retry=merge(merged, fresh) == merged)
    return dict(simulated_omission=True, live_source_reads=names, recovered_key=target,
                checks=checks, passed=all(checks.values()), elapsed_seconds=round(time.monotonic()-begin, 3),
                same_bytes={k: docs[k]["sha256"] == obtained[k]["sha256"] for k in names})


def replay(index, docs, aliases, split, cutoff, cap=80):
    """Use the live batching algorithm on cached histories, not live request timings."""
    full = evidence(docs, aliases, cutoff)
    prior = evidence(docs, aliases, split)
    selected, _ = choose(index, index, split)
    picked = {}
    batches = 0
    while True:
        batches += 1
        if drain(index, selected, picked, prior, split, aliases, cutoff,
                 lambda key: docs.get(key, {"matches": []}), cap, float("inf")):
            break
        # Round-trip through JSON just like the trial's cache between batches.
        picked = json.loads(json.dumps(picked))
    fresh = evidence(picked, aliases, cutoff)
    result = merge(prior, fresh)
    retry = merge(result, fresh)
    return dict(after=split, until=cutoff, batches=batches, reads=len(selected), missing_documents=len(selected - docs.keys()),
                expected_new=len(full.keys() - prior.keys()), detected_new=len(result.keys() - prior.keys()),
                distinct=len(result), missed=len(full.keys() - result.keys()), extra=len(result.keys() - full.keys()),
                same_evidence=full == result, duplicate_keys_on_retry=len(retry.keys() - result.keys()),
                identical_retry=retry == result, version_conflicts=len(conflicts(result)))


def validate_replay(r):
    return (r["expected_new"] > 0 and r["same_evidence"] and not r["missing_documents"]
            and r["identical_retry"] and not r["missed"] and not r["extra"] and not r["version_conflicts"])


def run(client, cap, cutoff, control=False):
    clock = time.monotonic()
    saved, frozen, docs, signature = baseline()
    audit = json.loads((STATE / "audit.json").read_text())
    if audit["snapshot"] != signature or audit["documents"].keys() != saved["failed"].keys():
        raise ValueError("audit mismatch")
    aliases = aliases_from(audit, docs)
    reference = evidence(docs, aliases, END)
    review = {p: v for p, v in audit["documents"].items() if metadata_only(v)}
    checks = [
        replay(frozen, docs, aliases, instant(a), instant(b), cap) for a, b in [
            ("2026-12-18T00:35:00Z", "2026-12-18T01:35:00Z"),
            ("2026-12-18T01:00:00Z", "2026-12-18T01:15:00Z"),
            ("2026-12-18T01:15:00Z", END),
            ("2026-12-17T14:00:00Z", "2026-12-17T15:00:00Z")]]
    report = dict(reference_keys=len(reference), version_conflicts=len(conflicts(reference)),
                  historical_metadata_only=len(review), historical_coverage="unverified",
                  historical_exceptions=len(saved["failed"]), replays=checks,
                  unchanged_production=True, cutoff=cutoff)
    put(OUT / "review.json", dict(audit=audit, retained_metadata_only=sorted(review)))
    put(OUT / "canonical.json", serialize(reference))
    if (not all(map(validate_replay, checks)) or conflicts(reference)
            or len(review) != len(saved["failed"])):
        report["status"] = "review_required"
        return report
    cursor = STATE / "delta.json"
    if cursor.exists():
        previous = json.loads(cursor.read_text())
        if previous["baseline"] != signature:
            raise ValueError("previous scope differs")
        prior, watermark = previous["index"], previous["cutoff"]
        known = restore(previous["events"])
    else:
        prior, watermark, known = frozen, END, reference
    if cutoff < watermark:
        raise ValueError("cutoff moved backwards")
    # Only the trial cursor can move. A changed historical file reopens its review.
    report.update(previous_cutoff=watermark, overlap_from=floor(watermark), prior_keys=len(known))
    scan = time.monotonic()
    current, retrieved, selected = {}, {}, set()
    spool = STATE / "in-flight.json"
    token = digest(cursor.read_bytes()) if cursor.exists() else signature
    restored, fetched = 0, 0
    try:
        if control:
            target = ("CVE-2022-4064", instant("2026-12-18T01:10:53Z"), "3")
            check = recovery_control(client, frozen, reference, docs, aliases, target, "2022-Nov")
            report["control"] = check
            if not check["passed"]:
                report["status"] = "control_failed"
                return report
            scan = time.monotonic()
        if spool.exists():
            batch = json.loads(spool.read_text())
            if batch["prior"] != token or not watermark <= batch["cutoff"] <= cutoff:
                raise ValueError("partial scan does not match previous cursor")
            current, retrieved, cutoff = batch["index"], batch["read"], batch["cutoff"]
            restored = len(retrieved)
            report["cutoff"] = cutoff
        else:
            for name, url in INDEXES.items():
                current[name] = parse_index(name, client.get(url))
                fetched += 1
        selected, removed = choose(prior, current, watermark)
        report.update(index_rows={k: len(v) for k, v in current.items()}, removed_paths=len(removed))
        if removed:
            put(OUT / "disappeared.json", removed)
            report["status"] = "index_review_required"
            return report
        report["changed_index_rows"] = sum(val != prior[k].get(path) for k, feed in current.items()
                                            for path, val in feed.items())
        if not drain(current, selected, retrieved, known, watermark, aliases, cutoff,
                     lambda key: read_document(client, key, cutoff), cap, scan + 460):
            report["status"] = "work_remaining"
            return report
        fresh = evidence(retrieved, aliases, cutoff)
        merged = merge(known, fresh)
        added = fresh.keys() - known.keys()
        changes = {k: merged[k] for k in merged if merged[k] != known.get(k)}
        unmatched = {(doc_id(p), d) for f in FEEDS for p, d in current[f].items()
                     if floor(watermark) <= d <= cutoff} - {(k, at) for k, at, v in fresh}
        put(OUT / "delta.json", serialize(changes))
        put(OUT / "review-queue.json", {"unmatched": sorted(unmatched), "conflicts": conflicts(merged)})
        report.update(new_keys=len(added), late_keys=sum(k[1] <= watermark for k in added),
                      evidence_updates=len(changes) - len(added), known_keys=len(merged),
                      unmatched=len(unmatched), version_conflicts=len(conflicts(merged)))
        if conflicts(merged) or unmatched:
            report["status"] = "unresolved_delta"
            return report
        # Advance atomically only after every selected source and comparison passed.
        put(cursor, dict(baseline=signature, index=current, cutoff=cutoff, events=serialize(merged)))
        spool.unlink(missing_ok=True)
        report["status"] = "delta_checked"
    except Cooldown as exc:
        report.update(status="cooldown", retry_after=utc(exc.until))
    except (FetchError, ValueError, TypeError, KeyError, OverflowError) as exc:
        report.update(status="incomplete", error=str(exc) if isinstance(exc, FetchError) else type(exc).__name__)
    finally:
        if report.get("status") in ("work_remaining", "cooldown", "incomplete") and selected:
            put(spool, dict(prior=token, cutoff=cutoff, index=current, read=retrieved))
        report.update(indexes_read=fetched, documents_restored=restored, documents_read=len(retrieved)-restored,
                      live_seconds=round(time.monotonic() - scan, 3),
                      elapsed_seconds=round(time.monotonic() - clock, 3))
        put(OUT / "reads.json", retrieved)
        put(OUT / "pending.json", sorted(selected - retrieved.keys()))
    return report


def main():
    args = Path(__file__).with_name("request.txt").read_text().splitlines()
    if len(args) != 3 or args[0] != "incremental" or not 1 <= int(args[1]) <= 200:
        raise ValueError("invalid trial request")
    result = run(Client(STATE, min_interval=1.5), int(args[1]), instant(utc(time.time())),
                 control=args[2].startswith("live-control-"))
    put(OUT / "incremental.json", result)
    print("DELTA", json.dumps(result, sort_keys=True))
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as dest:
            print("### MSRC incremental trial", file=dest)
            print("Trial evidence only. Historical coverage remains unverified.", file=dest)
            print("\n```json\n" + json.dumps(result, indent=2) + "\n```", file=dest)
    if result["status"] != "delta_checked":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
