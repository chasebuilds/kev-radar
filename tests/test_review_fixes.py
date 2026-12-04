"""Regression tests for the issues an independent review found on 2026-12-04."""

import io
import sqlite3
import urllib.error
from datetime import date
from email.message import Message

import pytest

from kevradar import db, feeds, net, pipeline, score

from .conftest import FakeFetcher, epss_csv, kev_doc, kev_entry

TODAY = date(2026, 12, 4)


def test_removed_kev_entry_gets_no_ransomware_points(con):
    db.load_kev(con, feeds.parse_kev(kev_doc([kev_entry("CVE-2024-0001", ransomware="Known"),
                                              kev_entry("CVE-2024-0002")])), "2026-12-01")
    db.load_kev(con, feeds.parse_kev(kev_doc([kev_entry("CVE-2024-0002")])), "2026-12-02")
    db.load_epss(con, feeds.parse_epss(epss_csv("2026-12-04", [("CVE-2024-0001", 0.9, 0.995),
                                                               ("CVE-2024-0002", 0.1, 0.9)])), "t")
    s = {x.cve_id: x for x in score.rescore(con, TODAY)}["CVE-2024-0001"]
    assert s.components["kev"] == 0 and s.components["ransomware"] == 0
    assert s.score <= score.W_EPSS + score.W_CVSS
    direct = score.score_one(score.Inputs("CVE-2024-0003", in_kev=False, ransomware=True, epss=1, epss_pct=1,
                                          cvss=10), TODAY)
    assert direct.score == 40


def test_missed_days_are_filled_in_day_by_day(con):
    days = {d: [("CVE-2026-0001", 0.01 * i, 0.5)] for i, d in enumerate(
        [date(2026, 11, 28), date(2026, 11, 29), date(2026, 11, 30), date(2026, 12, 1), date(2026, 12, 2)], 1)}
    routes = {feeds.epss_url(d): epss_csv(d.isoformat(), rows) for d, rows in days.items()}
    pipeline.refresh_epss(con, FakeFetcher({k: v for k, v in routes.items() if "11-28" in k}), date(2026, 11, 28), 1)
    r = pipeline.refresh_epss(con, FakeFetcher(routes), date(2026, 12, 2), days=2)
    assert r["loaded"] == ["2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02"]
    loaded = [x[0] for x in con.execute("SELECT score_date FROM epss_days ORDER BY 1")]
    assert loaded == ["2026-11-28", "2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02"]


def test_missing_older_file_is_skipped_and_gap_recorded(con):
    a = epss_csv("2026-11-30", [("CVE-2026-0001", 0.01, 0.5)])
    c = epss_csv("2026-12-02", [("CVE-2026-0001", 0.30, 0.9)])
    pipeline.refresh_epss(con, FakeFetcher({feeds.epss_url(date(2026, 11, 30)): a}), date(2026, 11, 30), 1)
    # 12-01 is missing on the server: the run goes on and the jump says what it was compared with.
    r = pipeline.refresh_epss(con, FakeFetcher({feeds.epss_url(date(2026, 12, 2)): c}), date(2026, 12, 2), 2)
    assert r["loaded"] == ["2026-12-02"]
    row = con.execute("SELECT prev_date FROM epss_jumps WHERE cve_id = 'CVE-2026-0001'").fetchone()
    assert row[0] == "2026-11-30"


def test_v1_database_migrates_to_v2(tmp_path):
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    raw.executescript(db.SCHEMA.replace(
        "  prev_date TEXT,               -- the day it was compared against (schema v2); usually score_date - 1\n",
        ""))
    raw.execute("PRAGMA user_version = 1")
    raw.execute("INSERT INTO epss_jumps VALUES ('2026-12-01', 'CVE-2026-0001', 0.1, 0.3, 0.5, 0.9)")
    raw.commit()
    raw.close()
    con = db.connect(path)
    assert con.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION == 2
    assert con.execute("SELECT prev_date FROM epss_jumps").fetchone()[0] is None
    con.close()


def _err(code, headers=None):
    h = Message()
    for k, v in (headers or {}).items():
        h[k] = v
    return urllib.error.HTTPError("u", code, "e", h, io.BytesIO(b""))


class _Ok:
    status = 200
    headers = Message()

    def read(self):
        return b"{}"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _opener(*steps):
    queue = list(steps)

    def open_(req, timeout=None):
        step = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(step, Exception):
            raise step
        return step
    return open_


def test_nvd_403_is_retried_but_not_elsewhere():
    f = net.Fetcher(opener=_opener(_err(403), _Ok()), sleep=lambda s: None)
    assert f.get(feeds.NVD_URL + "?cveId=CVE-2021-44228").status == 200
    g = net.Fetcher(opener=_opener(_err(403)), sleep=lambda s: None)
    with pytest.raises(net.FetchError, match="403"):
        g.get(feeds.KEV_URL)


def test_retry_after_is_capped_and_no_sleep_after_last_attempt():
    sleeps = []
    f = net.Fetcher(opener=_opener(_err(429, {"Retry-After": "3600"})), max_attempts=2, sleep=sleeps.append)
    with pytest.raises(net.FetchError):
        f.get(feeds.KEV_URL)
    assert sleeps == [net.MAX_RETRY_AFTER]


def _load_days(con, series):
    """series: list of (iso_day, rows). Loads them in order."""
    for d, rows in series:
        db.load_epss(con, feeds.parse_epss(epss_csv(d, rows)), "t")


def test_feed_wide_shift_detected_and_kept_out_of_ranking(con):
    base = [(f"CVE-2026-{i:04d}", 0.2, 0.9) for i in range(1, 501)]          # 500 CVEs at EPSS 0.20
    dropped = [(c, 0.01, 0.5) for c, _, _ in base]                            # all fall below 0.10
    series = [(f"2026-11-{d:02d}", base) for d in range(20, 26)] + [("2026-11-26", dropped),
                                                                     ("2026-11-27", dropped), ("2026-11-28", base)]
    _load_days(con, series)
    shifts = db.epss_shift_days(con)
    assert set(shifts) == {"2026-11-26", "2026-11-28"}
    assert con.execute("SELECT COUNT(*) FROM epss_jumps WHERE score_date = '2026-11-28'").fetchone()[0] == 500
    ranked = {s.cve_id for s in score.rescore(con, date(2026, 11, 28))}
    assert ranked == set()   # no KEV entries, nobody in the top percentile, and the only jumps are a shift


def test_ordinary_jump_still_ranks(con):
    base = [(f"CVE-2026-{i:04d}", 0.02, 0.5) for i in range(1, 501)]
    moved = [("CVE-2026-0001", 0.4, 0.97), *base[1:]]
    _load_days(con, [(f"2026-11-{d:02d}", base) for d in range(20, 27)] + [("2026-11-27", moved)])
    assert db.epss_shift_days(con) == {}
    assert {s.cve_id for s in score.rescore(con, date(2026, 11, 27))} == {"CVE-2026-0001"}
