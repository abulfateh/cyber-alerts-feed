"""Read only publication and revision metadata from Microsoft CVRF documents."""

import io
import json
import re
from datetime import datetime, timezone
from xml.etree import ElementTree as ET


def _value(value):
    if isinstance(value, dict):
        value = value.get("Value")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("missing CVRF field")
    return value.strip()


def _check_id(value, expected):
    if _value(value).casefold() != expected.casefold():
        raise ValueError("CVRF document ID mismatch")


def _revision(item, date, version):
    stamp = _value(date)
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)?", stamp):
        raise ValueError("invalid CVRF timestamp")
    try:
        dt = datetime.fromisoformat(stamp)
        # MSRC's XML can omit the UTC designator carried by its VEX counterpart.
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        at = dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        raise ValueError("invalid CVRF timestamp") from None
    return {"id": item, "at": at, "version": _value(version)}


def _json_month(body, expected):
    doc = json.loads(body, parse_int=str, parse_float=str)
    _check_id(doc["DocumentTracking"]["Identification"]["ID"], expected)
    items = doc["Vulnerability"]
    if not isinstance(items, list) or not items:
        raise ValueError("empty CVRF document")
    rows = []
    for item in items:
        identity = _value(item["CVE"])
        history = item["RevisionHistory"]
        if not isinstance(history, list) or not history:
            raise ValueError("missing CVRF history")
        for revision in history:
            rows.append(_revision(identity, revision["Date"], revision["Number"]))
    return len(items), rows


def _xml_month(body, expected):
    if b"<!DOCTYPE" in body or b"\x00" in body:
        raise ValueError("unexpected CVRF markup or encoding")
    stream = ET.iterparse(io.BytesIO(body), events=("start", "end"))
    _, root = next(stream)
    if root.tag.split("}")[-1] != "cvrfdoc":
        raise ValueError("unexpected CVRF root")
    rows = []
    count = depth = tracking = 0
    for event, node in stream:
        if event == "start":
            depth += 1
            continue
        if depth == 1:
            name = node.tag.split("}")[-1]
            if name == "DocumentTracking":
                _check_id(node.findtext("{*}Identification/{*}ID"), expected)
                tracking += 1
            elif name == "Vulnerability":
                identity = _value(node.findtext("{*}CVE"))
                revisions = node.findall("{*}RevisionHistory/{*}Revision")
                if not revisions:
                    raise ValueError("missing CVRF history")
                for revision in revisions:
                    rows.append(_revision(identity, revision.findtext("{*}Date"),
                                          revision.findtext("{*}Number")))
                count += 1
            # Drop the product tree and each processed vulnerability immediately.
            root.remove(node)
            node.clear()
        depth -= 1
    if tracking != 1 or not count or depth != -1:
        raise ValueError("incomplete CVRF document")
    return count, rows


def parse_month(body: bytes, expected_month: str) -> tuple[int, list[dict]]:
    """Return item count and all revisions, without filtering or deduplication."""
    try:
        if body[:64].removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"{"):
            return _json_month(body, expected_month)
        return _xml_month(body, expected_month)
    except (ET.ParseError, KeyError, TypeError, StopIteration, LookupError,
            RecursionError, UnicodeError, json.JSONDecodeError):
        raise ValueError("malformed CVRF document") from None
