"""Index explicit CVE fields, keeping incidental mentions out of the join."""
from datetime import UTC, datetime
import json
import re


_CVE = re.compile(r"(?<![A-Z0-9_])CVE-[0-9]{4}-[0-9]{4,19}(?![A-Z0-9_])", re.I | re.ASCII)


def _ids(record):
    ids = set()
    for field in ("cves", "cve", "cve_assessments", "kev"):
        values = record.get(field)
        for value in values if isinstance(values, list) else [values]:
            if isinstance(value, dict):
                value = value.get("cve") or value.get("cveId")
            if isinstance(value, str) and _CVE.fullmatch(value.strip()):
                ids.add(value.strip().upper())
    return ids


def _utc(value):
    if isinstance(value, str):
        try:
            t = datetime.fromisoformat(value)
            if t.tzinfo is not None:
                return t.astimezone(UTC)
        except (ValueError, OverflowError):
            pass
    return None


def build_index(feed):
    """Return structured CVE matches and the set of IDs only mentioned in text."""
    if not isinstance(feed, dict) or not isinstance(feed.get("items"), list):
        raise ValueError("missing feed items")
    owners, latest, mentions = {}, {}, set()
    for item in feed["items"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip():
            raise ValueError("invalid feed item")
        mentions.update(s.upper() for s in _CVE.findall(json.dumps(item, ensure_ascii=False)))
        events = item.get("events", [])
        if not isinstance(events, list) or any(not isinstance(e, dict) for e in events):
            raise ValueError("invalid feed events")
        if "news" in str(item.get("type", "")).casefold():
            continue
        primary = _ids(item)
        dated = {}
        for event in events:
            stamp = _utc(event.get("reported_at"))
            for cve in _ids(event):
                dated.setdefault(cve, [])
                if stamp:
                    dated[cve].append(stamp)
        # A later update to one CVE in a group must not advance its siblings.
        fallback = _utc(item.get("first_reported_at")) if dated else _utc(item.get("updated_at"))
        fallback = fallback or _utc(item.get("first_reported_at"))
        for cve in primary | dated.keys():
            owners.setdefault(cve, set()).add(item["id"])
            stamp = max(dated.get(cve, []), default=fallback if cve in primary else None)
            if stamp and (cve not in latest or stamp > latest[cve]):
                latest[cve] = stamp
    index = {cve: {"items": sorted(owners[cve]),
                   "last_at": latest[cve].isoformat().replace("+00:00", "Z") if cve in latest else None}
             for cve in sorted(owners)}
    return index, mentions.difference(index)
