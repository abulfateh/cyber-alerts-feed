"""Compare public identifiers only. Alert publication cannot establish MSRC coverage."""
import re
from urllib.parse import urlsplit

from collect import instant

LIMIT = 25
ID = re.compile(r"(?<![A-Z0-9_-])(?:CVE-[0-9]{4}-[0-9]{4,19}|ADV[0-9]{6})(?![A-Z0-9_-])", re.I | re.ASCII)
HOSTS = {"msrc.microsoft.com", "api.msrc.microsoft.com", "portal.msrc.microsoft.com"}


def _time(value):
    try:
        if isinstance(value, str) and re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", value):
            return instant(value)
    except (ValueError, OverflowError):
        pass
    return None


def _ids(values):
    # Legacy exports may have a single string, a delimited string, or objects.
    result = set()
    for value in values if isinstance(values, list) else [values]:
        if isinstance(value, dict):
            value = value.get("id") or value.get("cve")
        if isinstance(value, str):
            result.update(match.upper() for match in ID.findall(value))
    return result


def _official(source):
    if isinstance(source, dict):
        source = source.get("url")
    if isinstance(source, str):
        try:
            url = urlsplit(source)
            if (url.scheme in ("http", "https") and url.hostname in HOSTS
                    and not url.username and not url.password):
                return url.path
        except ValueError:
            pass
    return None


def _published(item, event):
    vendor = str(event.get("vendor") or item.get("vendor") or "").strip().casefold()
    sources = event.get("sources") or item.get("sources") or []
    paths = [_official(src) for src in (sources if isinstance(sources, list) else [sources])]
    if vendor not in ("microsoft", "microsoft corporation") and not any(p is not None for p in paths):
        return set()
    ids = _ids(event.get("cves") or event.get("cve")) or _ids(paths)
    if ids:
        return ids
    # Avoid assigning identifiers added later to earlier events in a grouped alert.
    if len(item["events"]) == 1:
        ids = _ids(item.get("cves") or item.get("cve"))
    parent = item.get("id")
    if not ids and isinstance(parent, str) and ID.fullmatch(parent):
        ids.add(parent.upper())
    return ids


def compare(feed, events, start, cutoff):
    """Compare (start, common_cutoff] by ID. Archive includes earlier publications."""
    start, cutoff = _time(start), _time(cutoff)
    health = feed.get("monitoring_health") if isinstance(feed, dict) else None
    checked = _time(health.get("checked_at")) if isinstance(health, dict) else None
    upper = min(checked, cutoff) if checked and cutoff else None
    result = dict(status="invalid_input", coverage="unverified", comparison="published_ids_only",
                  feed_checked_at=checked, start=start, common_cutoff=upper, malformed=0,
                  candidate_revisions=None, candidate_ids=None, archive_ids=None, published_ids=None,
                  archive_overlap=None, published_overlap=None, candidate_only=None,
                  publication_only=None, review={}, review_limit=LIMIT, truncated=False)
    if (not start or not upper or cutoff <= start or not isinstance(feed.get("items"), list)
            or not isinstance(events, dict)):
        return result
    if upper <= start:
        result["status"] = "no_overlap"
        return result
    archive, published, candidates = set(), set(), set()
    revisions = 0
    for key in events:
        if (not isinstance(key, tuple) or len(key) != 3 or not isinstance(key[0], str)
                or not ID.fullmatch(key[0]) or not (stamp := _time(key[1]))):
            result["malformed"] += 1
            continue
        if start < stamp <= upper:
            candidates.add(key[0].upper())
            revisions += 1
    for item in feed["items"]:
        if not isinstance(item, dict):
            result["malformed"] += 1
            continue
        if str(item.get("type")).strip().lower() not in ("vulnerability", "vulnerability_alert", "vulnerability alert"):
            continue
        if not isinstance(item.get("events"), list) or not item["events"]:
            result["malformed"] += 1
            continue
        for event in item["events"]:
            if not isinstance(event, dict):
                result["malformed"] += 1
                continue
            ids = _published(item, event)
            if not ids:
                continue
            when = _time(event.get("reported_at"))
            if not when:
                result["malformed"] += 1
                continue
            if when <= upper:
                archive.update(ids)
                if start < when:
                    published.update(ids)
    groups = dict(candidate_only=candidates - archive, publication_only=published - candidates,
                  archive_overlap=candidates & archive, published_overlap=candidates & published)
    result.update(status="partial_input" if result["malformed"] else "compared",
                  candidate_revisions=revisions, candidate_ids=len(candidates),
                  archive_ids=len(archive), published_ids=len(published),
                  review={k: sorted(v)[:LIMIT] for k, v in groups.items()},
                  truncated=any(len(v) > LIMIT for v in groups.values()),
                  **{k: len(v) for k, v in groups.items()})
    return result
