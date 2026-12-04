"""Polite HTTP for public feeds: one User-Agent, retries with backoff, conditional GETs, a disk cache.

Only GET requests to the fixed feed hosts below are made. Nothing here scans or probes anything.
"""

from __future__ import annotations

import email.utils
import hashlib
import json
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import __version__

USER_AGENT = f"kev-radar/{__version__} (open-source vulnerability prioritization; reads public feeds only)"

ALLOWED_HOSTS = (
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
    "services.nvd.nist.gov",
    "api.osv.dev",
)

RETRY_STATUS = {429, 500, 502, 503, 504}
RETRY_403_HOSTS = {"services.nvd.nist.gov"}   # NVD signals rate limiting with 403
MAX_RETRY_AFTER = 120.0


class FetchError(RuntimeError):
    pass


@dataclass
class Response:
    status: int
    body: bytes
    headers: dict[str, str]
    from_cache: bool = False


def _host(url: str) -> str:
    return urllib.parse.urlsplit(url).hostname or ""


def retry_after_seconds(value: str | None, now: float | None = None) -> float | None:
    """Parse a Retry-After header (seconds or an HTTP date)."""
    if not value:
        return None
    value = value.strip()
    if value.isdigit():
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError):
        return None
    return max(0.0, when - (now if now is not None else time.time()))


def backoff_delay(attempt: int, base: float = 2.0, cap: float = 60.0) -> float:
    """Exponential backoff with full jitter."""
    return random.uniform(0, min(cap, base * (2**attempt)))


class RateLimiter:
    """Keeps at least `interval` seconds between calls (NVD without a key: 5 requests per 30 s)."""

    def __init__(self, interval: float, clock=time.monotonic, sleep=time.sleep):
        self.interval = interval
        self._clock = clock
        self._sleep = sleep
        self._last: float | None = None

    def wait(self) -> None:
        if self._last is not None:
            gap = self._clock() - self._last
            if gap < self.interval:
                self._sleep(self.interval - gap)
        self._last = self._clock()


class Fetcher:
    def __init__(self, cache_dir: Path | None = None, max_attempts: int = 5, timeout: float = 120.0,
                 opener=None, sleep=time.sleep):
        self.cache_dir = cache_dir
        self.max_attempts = max_attempts
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen
        self._sleep = sleep
        self.requests_made = 0
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_paths(self, url: str) -> tuple[Path, Path] | None:
        if not self.cache_dir:
            return None
        key = hashlib.sha256(url.encode()).hexdigest()[:24]
        return self.cache_dir / f"{key}.body", self.cache_dir / f"{key}.meta.json"

    def get(self, url: str, *, conditional: bool = True, immutable: bool = False,
            limiter: RateLimiter | None = None) -> Response:
        """GET with retries. `immutable` returns a cached copy without asking the server again."""
        if _host(url) not in ALLOWED_HOSTS:
            raise FetchError(f"host not on the allow list: {_host(url)}")
        paths = self._cache_paths(url)
        meta: dict = {}
        if paths and paths[0].exists() and paths[1].exists():
            meta = json.loads(paths[1].read_text(encoding="utf-8"))
            if immutable:
                return Response(200, paths[0].read_bytes(), meta.get("headers", {}), from_cache=True)
        headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
        if conditional and meta:
            if meta.get("etag"):
                headers["If-None-Match"] = meta["etag"]
            if meta.get("last_modified"):
                headers["If-Modified-Since"] = meta["last_modified"]

        last_error: Exception | None = None
        for attempt in range(self.max_attempts):
            if limiter:
                limiter.wait()
            req = urllib.request.Request(url, headers=headers, method="GET")
            self.requests_made += 1
            try:
                with self._open(req, timeout=self.timeout) as resp:
                    body = resp.read()
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    if paths:
                        paths[0].write_bytes(body)
                        paths[1].write_text(json.dumps({
                            "url": url, "etag": hdrs.get("etag"), "last_modified": hdrs.get("last-modified"),
                            "headers": {k: hdrs[k] for k in ("etag", "last-modified", "content-type") if k in hdrs},
                        }), encoding="utf-8")
                    return Response(resp.status, body, hdrs)
            except urllib.error.HTTPError as e:
                if e.code == 304 and paths and paths[0].exists():
                    return Response(304, paths[0].read_bytes(), meta.get("headers", {}), from_cache=True)
                if e.code not in RETRY_STATUS and not (e.code == 403 and _host(url) in RETRY_403_HOSTS):
                    raise FetchError(f"HTTP {e.code} for {url}") from e
                last_error = e
                wait = retry_after_seconds(e.headers.get("Retry-After") if e.headers else None)
                wait = min(MAX_RETRY_AFTER, wait) if wait is not None else backoff_delay(attempt)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last_error = e
                wait = backoff_delay(attempt)
            if attempt < self.max_attempts - 1:
                self._sleep(wait)
        raise FetchError(f"gave up on {url} after {self.max_attempts} attempts: {last_error}")

