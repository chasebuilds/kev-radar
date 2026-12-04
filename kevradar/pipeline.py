"""Fetch the public feeds and load them. Each step is incremental and safe to rerun."""

from __future__ import annotations

import json
import logging
import sqlite3
from datetime import UTC, date, datetime, timedelta

from . import db, feeds
from .net import Fetcher, FetchError, RateLimiter

log = logging.getLogger("kevradar")

NVD_MIN_INTERVAL = 6.5     # NVD asks keyless clients for at most 5 requests per rolling 30 s
NVD_PAGE = 2000
NVD_OVERLAP = timedelta(hours=1)
EPSS_GAP_CAP = 30


def utcnow() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso_z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def refresh_kev(con: sqlite3.Connection, fetcher: Fetcher, run_date: str) -> dict:
    resp = fetcher.get(feeds.KEV_URL)
    cat = feeds.parse_kev(resp.body)
    result = db.load_kev(con, cat, run_date)
    result.update(version=cat.version, not_modified=resp.status == 304,
                  unknown_fields=sorted(cat.unknown_fields), missing_fields=sorted(cat.missing_fields))
    with con:
        db.set_state(con, "kev_drift", json.dumps({"unknown": result["unknown_fields"],
                                                   "missing": result["missing_fields"]}))
    log.info("KEV %s: %d entries, %d added, %d removed", cat.version, result["total"],
             len(result["added"]), len(result["removed"]))
    return result


def latest_epss_day(fetcher: Fetcher, today: date, look_back: int = 4) -> tuple[date, bytes]:
    """EPSS publishes once a day; today's file may not exist yet, so walk back a few days."""
    last_err: Exception | None = None
    for back in range(look_back):
        day = today - timedelta(days=back)
        try:
            return day, fetcher.get(feeds.epss_url(day), immutable=True).body
        except FetchError as e:
            last_err = e
    raise FetchError(f"no EPSS file in the last {look_back} days: {last_err}")


def refresh_epss(con: sqlite3.Connection, fetcher: Fetcher, today: date, days: int = 2) -> dict:
    """Load the newest EPSS day plus the days before it, oldest first, so every jump is day over day.

    Cold start: the last `days` days. Later runs: every day after the current one, so a missed run is
    filled in rather than skipped (capped at EPSS_GAP_CAP days)."""
    newest, raw = latest_epss_day(fetcher, today)
    loaded = {r[0] for r in con.execute("SELECT score_date FROM epss_days")}
    current = db.get_state(con, "epss_date")
    if current is not None:
        gap = (newest - date.fromisoformat(current)).days
        days = max(days, min(gap, EPSS_GAP_CAP))
    wanted = [newest - timedelta(days=i) for i in range(days - 1, -1, -1)]
    # Never load a day older than the current one: that would be a backfill with no jump detection.
    wanted = [d for d in wanted if d.isoformat() not in loaded and (current is None or d.isoformat() > current)]
    results = []
    for d in wanted:
        try:
            body = raw if d == newest else fetcher.get(feeds.epss_url(d), immutable=True).body
            day = feeds.parse_epss(body, expected_day=d)
        except (feeds.FeedError, FetchError) as e:
            if d == newest:
                raise
            log.warning("skipping EPSS %s: %s", d, e)
            continue
        results.append(db.load_epss(con, day, iso_z(utcnow())))
        log.info("EPSS %s: %d rows, %d jumps", day.score_date, len(day.rows), results[-1]["jumps"])
    return {"newest": newest.isoformat(), "loaded": [r["score_date"] for r in results],
            "jumps": sum(r["jumps"] for r in results)}


def nvd_url(params: dict, flags: tuple[str, ...] = ()) -> str:
    parts = list(flags) + [f"{k}={v}" for k, v in params.items()]
    return feeds.NVD_URL + "?" + "&".join(parts)


def _nvd_paged(fetcher: Fetcher, limiter: RateLimiter, params: dict, flags: tuple[str, ...] = ()):
    start = 0
    while True:
        page = feeds.parse_nvd_page(fetcher.get(nvd_url({**params, "resultsPerPage": NVD_PAGE,
                                                         "startIndex": start}, flags),
                                                conditional=False, limiter=limiter).body)
        yield page
        start += len(page.records)
        if not page.records or start >= page.total:
            return


def refresh_nvd(con: sqlite3.Connection, fetcher: Fetcher, now: datetime, budget: int = 40,
                limiter: RateLimiter | None = None) -> dict:
    """First run: every KEV CVE in one paged query. Later runs: everything NVD modified since the cursor.
    Then spend up to `budget` single-CVE lookups on ranked CVEs that still have no NVD row."""
    limiter = limiter or RateLimiter(NVD_MIN_INTERVAL)
    fetched_at = iso_z(now)
    cursor = db.get_state(con, "nvd_cursor")
    stored = 0
    if cursor is None:
        for page in _nvd_paged(fetcher, limiter, {}, flags=("hasKev",)):
            stored += db.upsert_nvd(con, page.records, fetched_at)
        mode = "kev-bootstrap"
    else:
        start = datetime.fromisoformat(cursor.replace("Z", "+00:00")) - NVD_OVERLAP
        for ws, we in feeds.nvd_windows(iso_z(start), iso_z(now)):
            for page in _nvd_paged(fetcher, limiter, {"lastModStartDate": ws, "lastModEndDate": we}):
                stored += db.upsert_nvd(con, page.records, fetched_at)
        mode = "incremental"
    with con:
        db.set_state(con, "nvd_cursor", iso_z(now))

    missing = [r[0] for r in con.execute(
        """SELECT c FROM (
             SELECT k.cve_id AS c, 2.0 AS rank FROM kev k WHERE k.removed_on IS NULL
             UNION ALL SELECT e.cve_id, e.epss FROM epss_current e WHERE e.percentile >= 0.99)
           WHERE c NOT IN (SELECT cve_id FROM nvd) AND c NOT IN (SELECT value FROM json_each(?))
           GROUP BY c ORDER BY MAX(rank) DESC, c LIMIT ?""",
        (db.get_state(con, "nvd_not_found", "[]"), budget))]
    not_found = json.loads(db.get_state(con, "nvd_not_found", "[]"))
    looked_up = 0
    for cve in missing:
        try:
            page = feeds.parse_nvd_page(fetcher.get(nvd_url({"cveId": cve}), conditional=False,
                                                    limiter=limiter).body)
        except FetchError as e:
            log.warning("NVD lookup %s failed: %s", cve, e)
            break
        looked_up += 1
        if page.records:
            stored += db.upsert_nvd(con, page.records, fetched_at)
        else:
            not_found.append(cve)
    with con:
        db.set_state(con, "nvd_not_found", json.dumps(list(dict.fromkeys(not_found))[-5000:]))
    log.info("NVD %s: %d records stored, %d single lookups", mode, stored, looked_up)
    return {"mode": mode, "stored": stored, "lookups": looked_up, "cursor": iso_z(now)}


def record_daily(con: sqlite3.Connection, run_date: str) -> dict:
    epss_date = db.get_state(con, "epss_date")
    row = {
        "run_date": run_date,
        "kev_total": con.execute("SELECT COUNT(*) FROM kev WHERE removed_on IS NULL").fetchone()[0],
        "kev_added": con.execute("SELECT COUNT(*) FROM kev_events WHERE run_date = ? AND event = 'added'",
                                 (run_date,)).fetchone()[0],
        "kev_removed": con.execute("SELECT COUNT(*) FROM kev_events WHERE run_date = ? AND event = 'removed'",
                                   (run_date,)).fetchone()[0],
        "epss_date": epss_date,
        "epss_jumps": con.execute("SELECT COUNT(*) FROM epss_jumps WHERE score_date = ?",
                                  (epss_date,)).fetchone()[0],
        "act_now": con.execute("SELECT COUNT(*) FROM priority WHERE tier = 'act-now'").fetchone()[0],
        "cvss_coverage": con.execute(
            """SELECT ROUND(AVG(CASE WHEN n.cvss_score IS NULL THEN 0.0 ELSE 1.0 END), 4)
               FROM priority p LEFT JOIN nvd n USING (cve_id)""").fetchone()[0],
    }
    with con:
        con.execute("INSERT OR REPLACE INTO daily VALUES (:run_date, :kev_total, :kev_added, :kev_removed, "
                    ":epss_date, :epss_jumps, :act_now, :cvss_coverage)", row)
    return row
