"""Read-only review of the fixed snapshot. Never replace its evidence."""
import json
import time
from collections import Counter
from pathlib import Path

from collect import (API, CSAF, OUT, SCHEMA, STATE, digest, history, parse_index,
                     put, report, utc)
from empty_check import inspect_empty
from identity_check import reconcile
from monthly import parse_month
from transport import Client, Cooldown, FetchError


def baseline():
    saved = json.loads((STATE / "snapshot.json").read_text())
    if saved.get("schema") != SCHEMA:
        raise ValueError("unexpected snapshot window")
    index = {}
    for name in ("updates", "vex", "advisories"):
        raw = (STATE / (name + ".index")).read_bytes()
        if digest(raw) != saved["index_sha"][name]:
            raise ValueError("damaged index")
        index[name] = parse_index(name, raw)
    docs = {}
    for file in sorted((STATE / "docs").glob("*.json")):
        entry = json.loads(file.read_text())
        key = entry["source"]
        if digest(key.encode()) != file.stem or key in docs:
            raise ValueError("bad document key")
        docs[key] = entry["record"]
    signature = digest(json.dumps(docs, sort_keys=True, separators=(",", ":")).encode())
    if signature != Path(__file__).with_name("baseline.sha256").read_text().strip():
        raise ValueError("lost or unexpected previous evidence")
    return saved, index, docs, signature


def audit(client):
    begin = time.monotonic()
    saved, index, docs, signature = baseline()
    summary, events, _ = report(index, docs)
    reviews, decisions = {}, []
    for key in sorted(saved["failed"]):
        if not key.startswith("cvrf/"):
            raise ValueError("unexpected pending document")
        mid = key.split("/")[1]
        first, last = index["updates"][mid]
        if last >= first:
            raise ValueError("expected historical date anomaly")
        url = API + "cvrf/" + mid
        try:
            xml = client.get(url)
            data = client.get(url, as_json=True)
            result = inspect_empty(xml, data, mid)
            result.update(xml_sha=digest(xml), json_sha=digest(data), index_dates=[first, last])
            if result["confirmed_empty"] and [result["xml"]["first"], result["xml"]["current"]] != [first, last]:
                result.update(confirmed_empty=False, reason="dates_differ_from_index")
            reviews[key] = result
        except FetchError as exc:
            reviews[key] = dict(confirmed_empty=False, reason=str(exc))
    conflicts = {(v["id"], v["at"]) for v in events if v["conflicting_versions"]}
    for key, stamp in sorted(conflicts):
        sources = {p[0] for v in events if (v["id"], v["at"]) == (key, stamp) for p in v["evidence"]}
        monthly = [s for s in sources if s.startswith("cvrf/")]
        vex = [s for s in sources if s.startswith("vex/")]
        decision = dict(id=key, at=stamp, resolved=False, reason="multiple_documents")
        if len(sources) == 2 and len(monthly) == len(vex) == 1:
            mid = monthly[0].split("/")[1]
            try:
                xml = client.get(API + "cvrf/" + mid)
                body = client.get(CSAF + vex[0])
                _, rows = parse_month(xml, mid)
                decision = reconcile(rows, json.loads(body), key, stamp)
                # Even if response serialization changes, the underlying evidence must match.
                vref = history("vex", vex[0][4:], body)
                mref = history("cvrf", mid, xml)
                decision["identical_bytes"] = all(docs[src]["sha256"] == r["sha256"]
                                                 for src, r in ((monthly[0], mref), (vex[0], vref)))
                for src, fresh in ((monthly[0], mref), (vex[0], vref)):
                    if any(docs[src][field] != fresh[field] for field in ("matches", "content", "revisions")):
                        decision.update(resolved=False, canonical=None, reason="snapshot_changed")
            except (ValueError, FetchError, KeyError, TypeError):
                decision.update(reason="no_fresh_confirmation")
        decision["sources"] = sorted(sources)
        decisions.append(decision)
    result = dict(snapshot=signature, documents=reviews, version_reviews=decisions,
                  reviewed_at=utc(time.time()), historical_coverage="unverified",
                  total_records=summary["unique_revision_keys"])
    put(OUT / "audit.json", result)
    put(STATE / "audit.json", result)
    print("AUDIT", json.dumps(dict(seconds=round(time.monotonic()-begin, 2),
                                   files=len(reviews), issues=Counter(x["reason"] for x in reviews.values()),
                                   versions=decisions)))


if __name__ == "__main__":
    try:
        audit(Client(STATE, min_interval=1.5))
    except Cooldown as exc:
        print("AUDIT deferred until", utc(exc.until))
        raise SystemExit(1)
