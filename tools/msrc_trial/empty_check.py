"""Classify empty CVRF payloads without treating them as historical coverage."""
import json
import re
from datetime import datetime, timezone
from xml.etree import ElementTree as ET


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def _one(node, name):
    result, = node.findall("{*}" + name)
    return result


def _value(value):
    if isinstance(value, dict):
        value = value["Value"]
    if not isinstance(value, str) or not value.strip():
        raise ValueError
    return value.strip()


def _date(value):
    text = _value(value)
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?", text):
        raise ValueError
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _tracking(mid, doc_id, first, current, revisions):
    first, current = _date(first), _date(current)
    dates = sorted(_date(date) for date in revisions)
    if not dates:
        raise ValueError
    sentinel = any(t[:4] in ("0001", "1601", "1753") for t in [first, current, *dates])
    return dict(id_matches=_value(doc_id).casefold() == mid.casefold(),
                first=first, current=current, revision_count=len(dates), revision_dates=dates,
                sentinel=sentinel, date_anomaly=sentinel or current < first
                or dates[0] < first or dates[-1] > current)


def inspect_empty(xml: bytes, payload: bytes, mid: str) -> dict:
    """Only an explicit empty JSON array corroborates zero XML entries."""
    result = dict(confirmed_empty=False, history_unverified=True, date_anomaly=None,
                  xml_items=None, json_items=None)
    reason = "invalid_xml"
    try:
        if b"<!DOCTYPE" in xml or b"\0" in xml:
            raise ValueError
        root = ET.fromstring(xml)
        if root.tag.split("}")[-1] != "cvrfdoc":
            raise ValueError
        result["xml_items"] = len(root.findall(".//{*}Vulnerability"))
        t = _one(root, "DocumentTracking")
        hist = _one(t, "RevisionHistory").findall("{*}Revision")
        x = result["xml"] = _tracking(
            mid, _one(_one(t, "Identification"), "ID").text, _one(t, "InitialReleaseDate").text,
            _one(t, "CurrentReleaseDate").text, [_one(r, "Date").text for r in hist])
        result["date_anomaly"] = x["date_anomaly"]
        reason = "invalid_json"
        doc = json.loads(payload, object_pairs_hook=_unique)
        if not isinstance(doc, dict) or any("nextlink" in k.lower() for k in doc):
            raise ValueError
        t = doc["DocumentTracking"]
        if not isinstance(t["RevisionHistory"], list):
            raise ValueError
        j = result["json"] = _tracking(
            mid, t["Identification"]["ID"], t["InitialReleaseDate"],
            t["CurrentReleaseDate"], [r["Date"] for r in t["RevisionHistory"]])
        result["date_anomaly"] |= j["date_anomaly"]
        items = doc.get("Vulnerability")
        if isinstance(items, list):
            result["json_items"] = len(items)
        if not x["id_matches"] or not j["id_matches"]:
            reason = "identity_mismatch"
        elif result["xml_items"] or result["json_items"]:
            reason = "nonempty"
        elif result["json_items"] is None:
            reason = "no_explicit_json_array"
        elif x != j:
            reason = "tracking_mismatch"
        else:
            result["confirmed_empty"] = True
            reason = "empty_anomalous_dates" if result["date_anomaly"] else "empty_payloads"
    except (ET.ParseError, ValueError, TypeError, LookupError, RecursionError, OverflowError):
        pass
    return dict(result, reason=reason)
