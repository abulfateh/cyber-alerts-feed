"""Serial, read-only MSRC downloads. No redirects or automatic retries."""
import math
import os
import re
import time
from contextlib import closing
from email.utils import parsedate_to_datetime
from http.client import HTTPException, HTTPSConnection
from pathlib import Path
from tempfile import NamedTemporaryFile


class FetchError(Exception):
    """Safe to display without including a response body or request data."""


class Cooldown(Exception):
    def __init__(self, until: float):
        self.until = until
        super().__init__(f"MSRC cooldown until UTC epoch {until:.0f}")


MONTH_RE = r"(?i:(?:[0-9]{4}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:-[a-z])?|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-[0-9]{4}))"


def _target(url):
    host, _, path = url.removeprefix("https://").partition("/")
    if url.startswith("https://"):
        if host == "api.msrc.microsoft.com":
            if path == "cvrf/v3.0/updates":
                return host, path, "application/json", 8
            if re.fullmatch(r"cvrf/v3\.0/cvrf/" + MONTH_RE, path):
                return host, path, "application/xml", 256
        if host == "msrc.microsoft.com":
            if re.fullmatch(r"csaf/(vex|advisories)/changes\.csv", path):
                return host, path, "text/csv, text/plain", 16
            if re.fullmatch(r"csaf/(vex|advisories)/[0-9]{4}/msrc_[A-Za-z0-9_.-]+\.json", path):
                return host, path, "application/json", 32
    raise FetchError("Outside the MSRC allowlist")


def _retry_time(value: str, now: float) -> float:
    try:
        if re.fullmatch(r"[0-9]+", value):
            return now + max(1, int(value))
        future = parsedate_to_datetime(value)
        if future.tzinfo and future.timestamp() > now:
            return future.timestamp()
    except (ValueError, OverflowError, OSError, TypeError):
        pass
    return now + 900


class Client:
    def __init__(self, state_dir: Path, min_interval: float = 1.0):
        if not math.isfinite(min_interval) or min_interval < 0:
            raise ValueError("Invalid request interval")
        state_dir.mkdir(parents=True, exist_ok=True)
        self._pause = state_dir / "cooldown"
        self._interval = min_interval
        self._next = 0.0

    def _wait(self):
        try:
            until = float(self._pause.read_text(encoding="ascii"))
            if not math.isfinite(until) or until < 0:
                raise ValueError
            if until > time.time():
                raise Cooldown(until)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            raise FetchError("Invalid cooldown state") from None
        delay = self._next - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        self._next = time.monotonic() + self._interval

    def get(self, url: str, *, as_json=False) -> bytes:
        host, path, accept, limit_mb = _target(url)
        if as_json:
            if accept != "application/xml":
                raise FetchError("JSON option only valid for monthly documents")
            accept = "application/json"
        self._wait()
        limit = limit_mb * 1024 * 1024
        headers = {"Accept": accept, "User-Agent": "MSRC-Revision-Trial/1.0"}
        try:
            with closing(HTTPSConnection(host, timeout=60)) as conn:
                conn.request("GET", "/" + path, headers=headers)
                with conn.getresponse() as response:
                    retry = response.getheader("Retry-After", "").strip()
                    if response.status in (429, 503) or (response.status in (502, 504) and retry):
                        until = _retry_time(retry, time.time())
                        with NamedTemporaryFile("w", dir=self._pause.parent, delete=False) as fp:
                            fp.write(str(until))
                        os.replace(fp.name, self._pause)
                        raise Cooldown(until)
                    if response.status != 200:
                        raise FetchError(f"HTTP {response.status}")
                    size = response.getheader("Content-Length")
                    if size is not None and not 0 < int(size) <= limit:
                        raise FetchError("Invalid response size")
                    data = response.read(limit + 1)
                    if not data or len(data) > limit or (size is not None and len(data) != int(size)):
                        raise FetchError("Empty, oversized or incomplete response")
                    return data
        except (OSError, HTTPException, ValueError) as exc:
            raise FetchError(f"MSRC request failed ({type(exc).__name__})") from None
