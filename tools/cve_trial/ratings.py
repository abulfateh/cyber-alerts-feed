"""Rate a CVE 5.x advisory for review, never for automatic publication."""

import re

LEVELS = ("UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
ALIASES = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}
VERSIONS = ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0")


def _obj(v):
    return v if isinstance(v, dict) else {}


def _rows(v):
    return (r for r in (v if isinstance(v, list) else []) if isinstance(r, dict))


def _name(v):
    s = " ".join(v.split())[:160] if isinstance(v, str) else ""
    return "" if s.lower() in ("n/a", "na", "unknown", "unspecified") else s


def _base(v, v2):
    if not isinstance(v, (int, float, str)) or not re.fullmatch(r"(?:[0-9](?:\.[0-9])?|10(?:\.0)?)", str(v)):
        return None
    n = float(v)
    if v2:  # CVSS 2.0 has no Critical band.
        return ("HIGH" if n >= 7 else "MEDIUM" if n >= 4 else "LOW"), n
    return LEVELS[1 + (n > 0) + (n >= 4) + (n >= 7) + (n >= 9)], n


def _ratings(container):
    for entry in (container, *_rows(container.get("metrics"))):
        for field in ("severity", "baseSeverity"):
            yield entry.get(field), None, field
        for key in VERSIONS:
            data = _obj(entry.get(key))
            base = _base(data.get("baseScore"), key == "cvssV2_0")
            if base:
                yield *base, key
            yield data.get("baseSeverity"), None, key
        other = _obj(entry.get("other"))
        content = other.get("content")
        for field in ("severity", "baseSeverity"):
            yield _obj(content).get(field), None, "other"
        if "severity" in _name(other.get("type")).lower():
            yield content, None, "other"
            for field in ("value", "text", "level", "rating", "other"):
                yield _obj(content).get(field), None, "other"


def rate(record):
    """Highest credible level wins. Text-only ratings never acquire a made-up score."""
    data = _obj(_obj(record).get("containers"))
    containers = [_obj(data.get("cna")), *_rows(data.get("adp"))]
    choices, affected = [], []
    for index, container in enumerate(containers):
        for row in _rows(container.get("affected")):
            affected.append((_name(row.get("vendor")), _name(row.get("product"))))
        for label, score, key in _ratings(container):
            level = _name(label).upper()
            level = ALIASES.get(level, level)
            if level in LEVELS[1:]:
                source = ("ADP" if index else "CNA") + ":" + key
                choices.append((level, score, source))
    level, score, source = max(choices, default=("UNKNOWN", None, ""),
                               key=lambda c: (LEVELS.index(c[0]), c[1] if c[1] is not None else -1))
    vendor, product = max(affected, key=lambda p: (bool(p[1]), bool(p[0])), default=("", ""))
    conflict = (len({c[0] for c in choices}) > 1 or
                len({c[1] for c in choices if c[1] is not None}) > 1)
    return dict(level=level, score=score, source=source, vendor=vendor, product=product,
                conflict=conflict)
