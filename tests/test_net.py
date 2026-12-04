import io
import urllib.error
from email.message import Message

import pytest

from kevradar import net


class FakeResp:
    def __init__(self, body, status=200, headers=None):
        self._body, self.status = body, status
        self.headers = Message()
        for k, v in (headers or {}).items():
            self.headers[k] = v

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def http_error(code, headers=None):
    h = Message()
    for k, v in (headers or {}).items():
        h[k] = v
    return urllib.error.HTTPError("https://www.cisa.gov/x", code, "err", h, io.BytesIO(b""))


class Script:
    """Replays a list of responses or exceptions and records the requests."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        step = self.steps.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def test_user_agent_names_project_only():
    assert net.USER_AGENT.startswith("kev-radar/")
    assert "@" not in net.USER_AGENT


def test_refuses_hosts_off_the_allow_list():
    f = net.Fetcher(opener=Script([]))
    with pytest.raises(net.FetchError, match="allow list"):
        f.get("https://example.com/feed.json")


def test_retries_then_succeeds_and_honors_retry_after():
    sleeps = []
    script = Script([http_error(503, {"Retry-After": "3"}), urllib.error.URLError("reset"), FakeResp(b"ok")])
    f = net.Fetcher(opener=script, sleep=sleeps.append)
    r = f.get(URL)
    assert r.body == b"ok" and len(script.requests) == 3
    assert sleeps[0] == 3.0
    assert script.requests[0].get_header("User-agent") == net.USER_AGENT


def test_gives_up_after_max_attempts():
    f = net.Fetcher(opener=Script([http_error(429)] * 3), max_attempts=3, sleep=lambda s: None)
    with pytest.raises(net.FetchError, match="gave up"):
        f.get(URL)


def test_non_retryable_status_fails_fast():
    script = Script([http_error(404)])
    f = net.Fetcher(opener=script, sleep=lambda s: None)
    with pytest.raises(net.FetchError, match="404"):
        f.get(URL)
    assert len(script.requests) == 1


def test_conditional_get_and_304_uses_cache(tmp_path):
    script = Script([FakeResp(b"v1", headers={"ETag": '"abc"', "Last-Modified": "Wed, 02 Dec 2026 00:00:00 GMT"}),
                     http_error(304)])
    f = net.Fetcher(cache_dir=tmp_path, opener=script, sleep=lambda s: None)
    assert f.get(URL).body == b"v1"
    r = f.get(URL)
    assert r.status == 304 and r.from_cache and r.body == b"v1"
    assert script.requests[1].get_header("If-none-match") == '"abc"'


def test_immutable_cache_skips_network(tmp_path):
    script = Script([FakeResp(b"day")])
    f = net.Fetcher(cache_dir=tmp_path, opener=script)
    url = "https://epss.empiricalsecurity.com/epss_scores-2026-12-01.csv.gz"
    f.get(url, immutable=True)
    assert f.get(url, immutable=True).from_cache
    assert len(script.requests) == 1


def test_rate_limiter_spaces_calls():
    t = [0.0]
    slept = []

    def sleep(s):
        slept.append(s)
        t[0] += s

    lim = net.RateLimiter(6.5, clock=lambda: t[0], sleep=sleep)
    lim.wait()
    t[0] += 1.0
    lim.wait()
    assert slept == [pytest.approx(5.5)]
    t[0] += 10
    lim.wait()
    assert len(slept) == 1


def test_retry_after_parsing():
    assert net.retry_after_seconds("7") == 7.0
    assert net.retry_after_seconds(None) is None
    assert net.retry_after_seconds("garbage") is None
    assert net.retry_after_seconds("Wed, 02 Dec 2026 00:00:10 GMT", now=1796169600.0) == pytest.approx(10.0)


def test_backoff_is_bounded():
    for attempt in range(10):
        assert 0 <= net.backoff_delay(attempt, base=2, cap=60) <= 60
