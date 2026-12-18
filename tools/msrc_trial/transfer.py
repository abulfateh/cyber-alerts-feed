"""Move only verified public MSRC metadata to an empty comparison cache."""
import base64
import gzip
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from collect import STATE, digest
from audit import baseline

FILES = {"snapshot.json", "updates.index", "advisories.index", "vex.index", "delta.json",
         "audit.json", "shadow.json"}
DOC = re.compile(r"docs/[a-f0-9]{64}\.json")
LIMIT = 40 * 1024 * 1024


def pack(folder):
    if (folder / "in-flight.json").exists():
        raise ValueError("scan incomplete")
    if (folder / "cooldown").exists() and float((folder / "cooldown").read_text()) > time.time():
        raise ValueError("cooldown pending")
    paths = [(folder / f) for f in sorted(FILES)] + sorted((folder / "docs").glob("*.json"))
    contents = {}
    for path in paths:
        name = path.relative_to(folder).as_posix()
        if (name not in FILES and not DOC.fullmatch(name)) or path.is_symlink():
            raise ValueError("unexpected metadata name")
        contents[name] = base64.b64encode(path.read_bytes()).decode("ascii")
    data = json.dumps(contents, sort_keys=True, separators=(",", ":")).encode()
    if len(data) > LIMIT:
        raise ValueError("metadata exceeds limit")
    return gzip.compress(data, mtime=0)


def restore(folder, payload, expected):
    if folder.exists() or not re.fullmatch(r"[a-f0-9]{64}", expected) or digest(payload) != expected:
        raise ValueError("refuse to overwrite state or restore unverified evidence")
    data = gzip.decompress(payload)
    if len(data) > LIMIT:
        raise ValueError("metadata exceeds limit")
    contents = json.loads(data)
    if not FILES.issubset(contents) or len(contents) == len(FILES):
        raise ValueError("missing evidence")
    with tempfile.TemporaryDirectory(dir=folder.parent) as tmp:
        target = Path(tmp) / "state"
        (target / "docs").mkdir(parents=True)
        for name, encoded in contents.items():
            if name not in FILES and not DOC.fullmatch(name):
                raise ValueError("unexpected metadata name")
            (target / name).write_bytes(base64.b64decode(encoded, validate=True))
        target.rename(folder)


def verify():
    _, _, _, signature = baseline()
    cursor = json.loads((STATE / "delta.json").read_text())
    audit = json.loads((STATE / "audit.json").read_text())
    ledger = json.loads((STATE / "shadow.json").read_text())
    if not (cursor["baseline"] == signature == audit["snapshot"]
            and ledger["paired_through"] <= cursor["cutoff"]):
        raise ValueError("invalid baseline or cursor")


if __name__ == "__main__":
    if sys.argv[1:] == ["export"]:
        verify()
        raw = pack(STATE)
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "restored"
            restore(destination, raw, digest(raw))
            if pack(destination) != raw:
                raise ValueError("metadata round trip failed")
        Path("seed.json.gz").write_bytes(raw)
        print("SEED", digest(raw), len(raw))
    elif sys.argv[1:] == ["restore"]:
        restore(STATE, Path("seed.json.gz").read_bytes(), os.environ["SEED_SHA"])
        verify()
    else:
        raise SystemExit("expected export or restore")
