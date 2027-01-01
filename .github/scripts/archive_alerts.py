"""Move older items from alerts.json into small immutable archive volumes.

alerts.json keeps the recent items plus an "archive" manifest. Nothing is lost:
the merged view (archive + alerts.json) must be identical before and after.
Standard library only. Usage: archive_alerts.py check|rotate [ROOT]
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys

KEEP_DAYS = 5            # items with activity in the last 5 days stay in alerts.json
MIN_KEEP_HOURS = 48      # never move anything more recent than this
TARGET_BYTES = 6_000_000 # above this, the oldest items move earlier
VOLUME_BYTES = 3_000_000
EVERY_HOURS = 20
NAME = re.compile(r"archive/alerts-(\d{4})-[0-9a-f]{12}\.json")


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def stamp(value):
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    except (AttributeError, ValueError):
        return None


def activity(item):
    times = [stamp(e.get("reported_at")) for e in item.get("events") or []]
    times = [t for t in times if t] or [t for t in [stamp(item.get("updated_at")), stamp(item.get("first_reported_at"))] if t]
    return max(times) if times else None


def merge_item(old, new):
    """The alerts.json copy wins; archived events it does not carry are kept."""
    a, h = old.get("events") or [], new.get("events") or []
    ids = {e["id"] for e in h}
    merged = {**old, **new}
    if any(e["id"] not in ids for e in a):
        mine = {e["id"]: e for e in h}
        known = {e["id"] for e in a}
        events = [mine.get(e["id"], e) for e in a] + [e for e in h if e["id"] not in known]
        merged["events"] = sorted(events, key=lambda e: stamp(e.get("reported_at")) or datetime.min.replace(tzinfo=timezone.utc))
        firsts = [v for v in (old.get("first_reported_at"), new.get("first_reported_at")) if stamp(v)]
        if firsts:
            merged["first_reported_at"] = min(firsts, key=stamp)
    return merged


def keyed(items, where):
    out = {}
    for item in items:
        if item["id"] in out:
            raise SystemExit(f"Duplicate item {item['id']} in {where}")
        out[item["id"]] = item
    return out


def load(root):
    feed = json.loads((root / "alerts.json").read_bytes())
    if feed.get("schema_version") != 1 or not feed.get("items"):
        raise SystemExit("Invalid alerts.json")
    volumes = []
    for v in (feed.get("archive") or {}).get("volumes", []):
        if not NAME.fullmatch(v["file"]):
            raise SystemExit("Invalid archive name")
        raw = (root / v["file"]).read_bytes()
        if hashlib.sha256(raw).hexdigest()[:12] != v["file"][-17:-5]:
            raise SystemExit("Archive content does not match its name: " + v["file"])
        volumes.append([int(NAME.fullmatch(v["file"])[1]), json.loads(raw)["items"]])
    return feed, volumes


def merged_view(hot, volumes):
    view = keyed([i for _, items in volumes for i in items], "archive")
    for key, item in keyed(hot, "alerts.json").items():
        view[key] = merge_item(view[key], item) if key in view else item
    return view


def choose(items, now):
    """IDs to move, oldest first. Items without a readable time stay."""
    rows = sorted(((activity(i), i) for i in items if activity(i)), key=lambda r: r[0])
    left = sum(len(dump(i)) for i in items)
    out = []
    for when, item in rows:
        if when > now - timedelta(hours=MIN_KEEP_HOURS):
            break
        if when > now - timedelta(days=KEEP_DAYS) and left <= TARGET_BYTES:
            break
        out.append(item["id"])
        left -= len(dump(item))
    return out if len(out) < len(items) else out[:-1]


def due(feed, now):
    moving = choose(feed["items"], now)
    last = stamp((feed.get("archive") or {}).get("rotated_at"))
    size = sum(len(dump(i)) for i in feed["items"])
    return moving if moving and (not last or now - last >= timedelta(hours=EVERY_HOURS) or size > TARGET_BYTES) else []


def index_row(item, file):
    events = item.get("events") or []
    row = {"id": item["id"], "type": item.get("type"), "file": file, "title": item.get("title"),
           "product": item.get("product"), "vendor": item.get("vendor"),
           "organizations": [o.get("name") if isinstance(o, dict) else o for o in (item.get("display_identity") or {}).get("affected_organizations") or []],
           "cves": item.get("cves"),
           "kev": sorted({k["cve"] for e in events for k in e.get("kev") or [] if isinstance(k, dict) and k.get("status") == "listed" and k.get("cve")}),
           "severity": item.get("severity"), "exploitability_status": item.get("exploitability_status"),
           "first_reported_at": item.get("first_reported_at"), "last_reported_at": events[-1].get("reported_at") if events else None,
           "events": [e["id"] for e in events]}
    return {k: v for k, v in row.items() if v not in (None, "", [])}


def rotate(root, now):
    feed, volumes = load(root)
    before = merged_view(feed["items"], volumes)
    moving = due(feed, now)
    if not moving:
        return 0
    move = set(moving)
    # A returning item leaves its old volume and is archived again in full.
    for volume in volumes:
        volume[1] = [i for i in volume[1] if i["id"] not in move]
    for key in moving:
        item = before[key]
        size = len(dump(item))
        if not volumes or sum(len(dump(i)) + 1 for i in volumes[-1][1]) + size > VOLUME_BYTES:
            volumes.append([volumes[-1][0] + 1 if volumes else 1, []])
        volumes[-1][1].append(item)
    hot = [i for i in feed["items"] if i["id"] not in move]
    if not hot:
        raise SystemExit("alerts.json would be empty")
    if {k: dump(v) for k, v in merged_view(hot, volumes).items()} != {k: dump(v) for k, v in before.items()}:
        raise SystemExit("The merged view would change; nothing written")

    previous = {v["file"] for v in (feed.get("archive") or {}).get("volumes", [])}
    files, rows, index = {}, [], []
    for number, items in volumes:
        if not items:
            continue
        raw = dump({"schema_version": 1, "volume": number, "items": items}) + b"\n"
        name = f"archive/alerts-{number:04d}-{hashlib.sha256(raw).hexdigest()[:12]}.json"
        files[name] = raw
        rows.append({"file": name, "records": len(items), "bytes": len(raw)})
        index += [index_row(i, name) for i in items]
    when = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    feed["items"] = hot
    feed["counts"].update(records=len(hot), vulnerability=sum(i["type"] == "vulnerability" for i in hot), news=sum(i["type"] == "news" for i in hot))
    feed["archive"] = {"schema_version": 1, "rotated_at": when, "records": sum(r["records"] for r in rows), "index": "archive/index.json", "volumes": rows}
    files["archive/index.json"] = dump({"schema_version": 1, "generated_at": when, "records": len(index), "items": index}) + b"\n"
    (root / "archive").mkdir(exist_ok=True)
    for name, raw in files.items():
        (root / name).write_bytes(raw)
    (root / "alerts.json").write_bytes(dump(feed) + b"\n")
    # Keep the volumes of the previous version: a cached alerts.json may still name them.
    for path in (root / "archive").glob("alerts-*.json"):
        name = "archive/" + path.name
        if NAME.fullmatch(name) and name not in files and name not in previous:
            path.unlink()
    # Read everything back from disk.
    again, stored = load(root)
    if {k: dump(v) for k, v in merged_view(again["items"], stored).items()} != {k: dump(v) for k, v in before.items()}:
        raise SystemExit("Read-back mismatch")
    print(f"Moved {len(moving)} items. alerts.json: {len(hot)} items, {(root / 'alerts.json').stat().st_size} bytes. "
          f"Archive: {len(index)} items in {len(rows)} volumes. Merged view unchanged: {len(before)} items.")
    return len(moving)


if __name__ == "__main__":
    base = Path(sys.argv[2] if len(sys.argv) > 2 else ".")
    clock = datetime.now(timezone.utc)
    if sys.argv[1] == "check":
        count = len(due(json.loads((base / "alerts.json").read_bytes()), clock))
        print(f"{count} items to move")
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                print(f"due={'true' if count else 'false'}", file=out)
    elif sys.argv[1] == "rotate":
        if not rotate(base, clock):
            print("Nothing to move.")
    else:
        raise SystemExit("Use check or rotate")
