"""Compare a CVRF item's entire history with a single VEX tracking record."""


def reconcile(month_rows: list[dict], vex_doc: dict, target: str, stamp: str) -> dict:
    """Return a scoped version decision. Preserve both sources' original numbering."""
    from collect import identity, instant, version

    audit = {"resolved": False, "canonical": None, "cvrf": [], "vex": []}

    def result(reason, canonical=None):
        return dict(audit, reason=reason, resolved=canonical is not None, canonical=canonical)

    def number(raw):
        if type(raw) not in (str, int):
            raise ValueError("invalid version")
        version(raw)
        return str(raw).strip()

    try:
        key, when = identity(target), instant(stamp)
        audit.update(id=key, at=when)
        track = vex_doc["document"]["tracking"]
        if identity(track["id"]) != key:
            return result("different_document")
        if "vulnerabilities" in vex_doc:
            cves = [identity(i["cve"]) for i in vex_doc["vulnerabilities"]]
            if cves != [key]:
                return result("ambiguous_document_identity")
        audit["cvrf"] = sorted([instant(r["at"]), number(r["version"])]
                               for r in month_rows if identity(r["id"]) == key)
        for row in track["revision_history"]:
            legacy = row.get("legacy_version")
            audit["vex"].append([instant(row["date"]), number(row["number"]),
                                 None if legacy is None else number(legacy)])
        audit["vex"].sort(key=lambda row: row[0])
        cvrf, vex = audit["cvrf"], audit["vex"]
        if not cvrf or len(cvrf) != len(vex):
            return result("history_size_mismatch")
        dates = [r[0] for r in cvrf]
        if dates != [r[0] for r in vex] or len(set(dates)) != len(dates) or when not in dates:
            return result("unmatched_or_ambiguous_date")
        monthly = [version(r[1]) for r in cvrf]
        native = [version(r[1]) for r in vex]
        legacy = [version(r[2] or r[1]) for r in vex]
        count = len(dates)
        if len(set(monthly)) != count or len(set(native)) != count:
            return result("repeated_version")
        if (instant(track["current_release_date"]) != dates[-1]
                or version(number(track["version"])) != native[-1]
                or ("initial_release_date" in track
                    and instant(track["initial_release_date"]) != dates[0])):
            return result("tracking_bounds_mismatch")
        chosen = monthly[dates.index(when)]
        if monthly == legacy:
            return result("documented_version_history", chosen)
        # Override a contradictory legacy label only with a complete, matching
        # native sequence. Never infer equivalence from a matching date alone.
        if count >= 2 and native == monthly == [str(i) for i in range(1, count + 1)]:
            return result("native_history_matches_legacy_disagrees", chosen)
        return result("conflicting_version_history")
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError):
        return result("invalid_history")
