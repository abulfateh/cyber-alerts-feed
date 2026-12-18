"""Isolated, fixed-window metadata collection. Never updates a live feed."""
import csv
import hashlib
import io
import json
import os
import re
import time
from xml.etree import ElementTree as ET
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from monthly import parse_month
from transport import Client, Cooldown, FetchError, MONTH_RE

START = "2026-12-17T00:00:00.000000Z"
END = "2026-12-18T09:35:04.807000Z"
API = "https://api.msrc.microsoft.com/cvrf/v3.0/"
CSAF = "https://msrc.microsoft.com/csaf/"
FEEDS = ("advisories", "vex")
INDEXES = {"updates": API + "updates", **{f: CSAF + f + "/changes.csv" for f in FEEDS}}
STATE = Path("msrc-state")
OUT = Path("trial-results")
# Fixed snapshots can be resumed. This state is never a live checkpoint.
SCHEMA = [1, START, END]


def instant(value):
    value = datetime.fromisoformat(value)
    if not value.tzinfo:
        raise ValueError("missing UTC offset")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def identity(value):
    name = value.upper().removeprefix("MSRC_")
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9_.-]{1,95}", name):
        raise ValueError("bad identifier")
    return name


def version(value):
    value = str(value).strip()
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", value):
        raise ValueError("bad version")
    # 9.0 and 9 may refer to the same legacy version. Keep 1.10 distinct from 1.1.
    return value.removesuffix(".0") if value.count(".") == 1 else value


def put(file, data):
    tmp = file.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False))
    tmp.replace(file)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def parse_index(name, body):
    if name == "updates":
        obj = json.loads(body)
        if any("nextlink" in k.lower() for k in obj):
            raise ValueError("paged index")
        rows = {}
        for row in obj["value"]:
            mid = row["ID"]
            if (not re.fullmatch(MONTH_RE, mid)
                    or row["CvrfUrl"] != API + "cvrf/" + mid or mid in rows):
                raise ValueError("invalid month reference")
            initial, last = instant(row["InitialReleaseDate"]), instant(row["CurrentReleaseDate"])
            rows[mid] = [initial, last]
    else:
        rows = {}
        for path, date in csv.reader(io.StringIO(body.decode("utf-8-sig")), strict=True):
            if not re.fullmatch(r"[0-9]{4}/msrc_[A-Za-z0-9_.-]+\.json", path) or path in rows:
                raise ValueError("invalid or repeated CSAF path")
            rows[path] = instant(date)
    if not rows:
        raise ValueError("empty index")
    return rows


def doc_id(path):
    return identity(path.split("/")[-1].removesuffix(".json"))


def history(kind, path, body, *, start=None, end=None):
    start, end = start or START, end or END
    fingerprint = None
    if kind == "cvrf":
        count, rows = parse_month(body, path)
    else:
        data = json.loads(body)
        track = data["document"]["tracking"]
        key = identity(track["id"])
        if key != doc_id(path):
            raise ValueError("document identity mismatch")
        rows = []
        for r in track["revision_history"]:
            rows.append({"id": key, "at": r["date"], "version": r.get("legacy_version") or r["number"],
                         "native": r["number"]})
        if not rows or not any(instant(r["at"]) == instant(track["current_release_date"])
                               and str(r["native"]) == str(track["version"]) for r in rows):
            raise ValueError("incomplete revision history")
        count = 1
        if data.get("vulnerabilities"):
            fingerprint = digest(json.dumps(data["vulnerabilities"], sort_keys=True).encode())
    relevant = []
    for row in rows:
        stamp = instant(row["at"])
        if start <= stamp <= end:
            relevant.append([identity(row["id"]), stamp, version(row["version"]),
                             str(row["version"]), str(row.get("native", row["version"]))])
    return dict(items=count, revisions=len(rows), matches=relevant,
                sha256=digest(body), content=fingerprint)


def plan(index, done):
    months = index["updates"]
    selected = [m for m, (first, last) in months.items()
                if START <= last <= END or START <= first <= END]
    uncertain = [m for m, (first, last) in months.items()
                 if m not in selected and (last < first or last > END or first > END)]
    # Prioritize the full monthly documents, then the shorter advisories queue.
    tasks = {"cvrf/" + m: API + "cvrf/" + m for m in selected}
    seen_ids = {r[0] for record in done.values() for r in record["matches"]}
    for kind in FEEDS:
        for path, date in index[kind].items():
            if START <= date <= END:
                seen_ids.add(doc_id(path))
    for kind in FEEDS:
        for path, date in index[kind].items():
            if date >= START or doc_id(path) in seen_ids:
                key = kind + "/" + path
                tasks[key] = CSAF + key
    for month in uncertain:
        tasks["cvrf/" + month] = API + "cvrf/" + month
    return tasks, selected, uncertain


def report(index, done):
    tasks, selected, uncertain = plan(index, done)
    counts = {}
    for kind in FEEDS:
        paths = [p for p, d in index[kind].items() if START <= d <= END]
        counts[kind] = [sum(kind + "/" + p in done for p in paths), len(paths)]
    counts["monthly"] = [sum("cvrf/" + m in done for m in selected), len(selected)]
    counts["other_months_to_verify"] = [sum("cvrf/" + m in done for m in uncertain), len(uncertain)]
    by_date = {(doc_id(p), d) for f in FEEDS for p, d in index[f].items() if START <= d <= END}
    events = defaultdict(list)
    versions = defaultdict(set)
    for source, record in done.items():
        for key, at, ver, raw, native in record["matches"]:
            events[key, at, ver].append([source, raw, native])
            versions[key, at].add(ver)
    # A matching timestamp helps prioritize work. It never certifies another document.
    missing = sorted(by_date - set(versions))
    matches = [dict(id=key, at=at, version=ver, evidence=proof,
                    exact_index_time=(key, at) in by_date, conflicting_versions=len(versions[key, at]) > 1)
               for (key, at, ver), proof in sorted(events.items())]
    pairs = []
    for p in index["advisories"]:
        a, v = done.get("advisories/" + p), done.get("vex/" + p)
        if a and v and a["content"] and v["content"]:
            pairs.append(a["content"] != v["content"])
    summary = dict(distinct_index_times=len(by_date), uncorroborated_index_times=len(missing),
                   index_rows={k: len(v) for k, v in index.items()}, in_window=counts,
                   monthly_missing=[m for m in selected if "cvrf/" + m not in done],
                   monthly_records=sum(v["items"] for k, v in done.items() if k.startswith("cvrf/")),
                   histories_read=sum(v["revisions"] for v in done.values()),
                   verified_documents=len(done), outstanding=len(tasks.keys() - done.keys()),
                   unique_revision_keys=len(matches), evidence_rows=sum(map(len, events.values())),
                   missing_index_timestamp=sum(not e["exact_index_time"] for e in matches),
                   version_conflicts=sum(len(v) > 1 for v in versions.values()),
                   paired_content_differences=sum(pairs), paired_comparisons=len(pairs))
    # The positive controls measure point-in-time recall, never coverage.
    controls = {
        "publication": ("CVE-2026-124115", ["2026-12-17T08:00:00Z"]),
        "old_month": ("CVE-2007-3205", ["2026-12-18T01:10:28Z"]),
        "stale_index": ("CVE-2022-4064", ["2026-12-18T01:10:53Z"]),
        "legacy": ("CVE-2022-2879", ["2026-12-18T01:10:45Z"]),
        "two_versions": ("CVE-2026-146057", ["2026-12-18T01:05:35Z", "2026-12-18T01:28:23Z"]),
    }
    summary["controls"] = {
        label: [len(versions.get((key, instant(t)), set())) for t in dates]
        for label, (key, dates) in controls.items()
    }
    return summary, matches, missing


def explain_month(body, exc, path):
    """Keep only counts and fixed reason codes when validation fails."""
    reason = str(exc)
    if not re.fullmatch(r"[A-Za-z ]{3,50}", reason):
        reason = "invalid CVRF data"
    if b"<!DOCTYPE" in body or b"\x00" in body:
        return "unsupported CVRF markup"
    info = Counter()
    try:
        for _, node in ET.iterparse(io.BytesIO(body)):
            tag = node.tag.split("}")[-1]
            if tag == "DocumentTracking":
                info["id_matches"] = int((node.findtext("{*}Identification/{*}ID") or "").casefold() == path.casefold())
                info["document_revisions"] = len(node.findall("{*}RevisionHistory/{*}Revision"))
            if tag == "Vulnerability":
                info["items"] += 1
                info["without_history"] += int(not node.findall("{*}RevisionHistory/{*}Revision"))
                info["without_id"] += int(not node.findtext("{*}CVE"))
                node.clear()
    except ET.ParseError:
        return "malformed XML"
    return reason + " " + json.dumps(dict(info), sort_keys=True)


def priority(key, failed, pairs, gaps):
    kind, path = key.split("/", 1)
    order = 0 if kind == "cvrf" else 1 if kind == "advisories" else 2 if path in pairs else 3 if path in gaps else 4
    if kind == "vex" and doc_id(path) in {"CVE-2022-4064", "CVE-2022-2879", "CVE-2007-3205", "CVE-2026-146057"}:
        order = 2
    failures = failed.get(key, {}).get("attempts", 0)
    if kind == "cvrf" and failures == 1:
        return 0, order
    return failures, order


def run(client, limit, seconds=480):
    start = time.monotonic()
    for folder in (STATE, OUT):
        folder.mkdir(parents=True, exist_ok=True)
    manifest = STATE / "snapshot.json"
    cache = json.loads(manifest.read_text()) if manifest.exists() else dict(schema=SCHEMA, index_sha={}, failed={}, indexes_at={})
    if cache["schema"] != SCHEMA:
        raise ValueError("snapshot window mismatch")
    index, done = {}, {}
    for file in sorted((STATE / "docs").glob("*.json")):
        entry = json.loads(file.read_text())
        done[entry["source"]] = entry["record"]
    restored = len(done)
    started_at = utc(time.time())
    print("MSRC restored validated documents:", restored, flush=True)
    reason = "queue_drained"
    attempts = 0
    errors = Counter()
    try:
        for name, url in INDEXES.items():
            f = STATE / (name + ".index")
            if name in cache["index_sha"]:
                body = f.read_bytes()
                if digest(body) != cache["index_sha"][name]:
                    raise ValueError("damaged index cache")
                index[name] = parse_index(name, body)
            else:
                body = client.get(url)
                index[name] = parse_index(name, body)
                f.write_bytes(body)
                cache["index_sha"][name] = digest(body)
                cache["indexes_at"][name] = utc(time.time())
                put(manifest, cache)
            print("MSRC index", name, len(index[name]), flush=True)
        (STATE / "docs").mkdir(exist_ok=True)
        attempted = set()
        while True:
            tasks, _, _ = plan(index, done)
            # Do not loop on documents already rejected twice by the parser.
            pending = [k for k in tasks if k not in done and k not in attempted
                       and cache["failed"].get(k, {}).get("attempts", 0) < 2]
            pairs = {p for p, date in index["advisories"].items() if START <= date <= END}
            # Prioritize index timestamps without corroboration in another document.
            matched = {(r[0], r[1]) for rec in done.values() for r in rec["matches"]}
            gaps = {p for p, date in index["vex"].items() if (doc_id(p), date) not in matched}
            pending.sort(key=lambda k: priority(k, cache["failed"], pairs, gaps))
            if not pending:
                if tasks.keys() - done.keys():
                    reason = "unresolved_documents"
                break
            for key in pending:
                if attempts >= limit or time.monotonic() - start >= seconds:
                    reason = "batch_boundary"
                    break
                attempted.add(key)
                attempts += 1
                kind, path = key.split("/", 1)
                try:
                    body = client.get(tasks[key])
                    record = history(kind, path, body)
                except (FetchError, ValueError, KeyError, TypeError, OverflowError) as exc:
                    error = str(exc) if isinstance(exc, FetchError) else type(exc).__name__
                    if kind == "cvrf" and isinstance(exc, ValueError):
                        error = explain_month(body, exc, path)
                    errors[error] += 1
                    previous = cache["failed"].get(key, {}).get("attempts", 0)
                    cache["failed"][key] = dict(attempts=previous + 1, error=error)
                    if errors[error] >= 3 and (error.startswith("HTTP 4") or error.startswith("MSRC request failed")):
                        reason = "repeated_request_errors"
                        break
                else:
                    done[key] = record
                    cache["failed"].pop(key, None)
                    put(STATE / "docs" / (digest(key.encode()) + ".json"), dict(source=key, record=record))
                if attempts % 10 == 0:
                    print("MSRC processed", attempts, "total verified", len(done), flush=True)
            if reason != "queue_drained":
                break
    except Cooldown as exc:
        reason = "server_cooldown"
        cache["resume_after"] = utc(exc.until)
    except (FetchError, ValueError, KeyError, TypeError, csv.Error) as exc:
        reason = "index_error"
        print("MSRC index failure", name, str(exc)[:110] if isinstance(exc, (FetchError, ValueError)) else type(exc).__name__)
    if reason != "server_cooldown":
        cache.pop("resume_after", None)
    put(manifest, cache)
    summary = {}
    if len(index) == len(INDEXES):
        summary, matches, missing = report(index, done)
        put(OUT / "unmatched.json", missing)
        put(OUT / "revisions.json", matches)
        put(OUT / "documents.json", done)
        put(OUT / "outstanding.json", sorted(plan(index, done)[0].keys() - done.keys()))
    status = "partial"
    if (summary and not summary["outstanding"] and not summary["version_conflicts"]
            and not summary["uncorroborated_index_times"]
            and all(n == 1 for counts in summary["controls"].values() for n in counts)):
        status = "bounded_queue_checked"
    summary.update(status=status, reason=reason, restored=restored, verified_now=len(done) - restored,
                   start=START, cutoff=END, started_at=started_at, elapsed_seconds=round(time.monotonic() - start, 2),
                   errors=dict(errors), resume_after=cache.get("resume_after"), unresolved_errors=len(cache["failed"]))
    if cache["failed"]:
        print("MSRC failure reasons", dict(Counter(r["error"] for r in cache["failed"].values())))
    put(OUT / "report.json", summary)
    put(OUT / "snapshot.json", cache)
    line = json.dumps(summary, sort_keys=True)
    print("REPORT " + line, flush=True)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            print("### MSRC trial · " + status, file=f)
            print("Fixed window. Counts describe review candidates only. Production is unchanged.", file=f)
            print("\n```json\n" + json.dumps(summary, indent=2) + "\n```", file=f)
    return summary


if __name__ == "__main__":
    request = Path(__file__).with_name("request.txt").read_text().splitlines()
    if len(request) != 3 or request[0] != "collect" or not 1 <= int(request[1]) <= 250:
        raise ValueError("Expected collect, bounded request count and a batch label")
    result = run(Client(STATE, min_interval=1.5), int(request[1]))
    if result["reason"] in ("index_error", "repeated_request_errors"):
        raise SystemExit(1)
