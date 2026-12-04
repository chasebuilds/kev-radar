"""SQLite schema and idempotent loaders. Running a load twice with the same input leaves the same rows."""

from __future__ import annotations

import json
import sqlite3
import statistics
from pathlib import Path

from .feeds import EpssDay, KevCatalog, NvdRecord

SCHEMA_VERSION = 2

SCHEMA = """
CREATE TABLE IF NOT EXISTS kev (
  cve_id TEXT PRIMARY KEY CHECK (cve_id GLOB 'CVE-[0-9][0-9][0-9][0-9]-[0-9]*'),
  vendor TEXT NOT NULL,
  product TEXT NOT NULL,
  name TEXT NOT NULL,
  date_added TEXT NOT NULL,
  due_date TEXT,
  ransomware INTEGER NOT NULL CHECK (ransomware IN (0, 1)),
  short_description TEXT NOT NULL,
  cwes TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL,      -- run date this pipeline first saw the entry
  last_seen TEXT NOT NULL,       -- run date it was last present in the catalog
  removed_on TEXT                -- set if it disappears from the catalog
);
CREATE INDEX IF NOT EXISTS kev_vendor ON kev(vendor);
CREATE INDEX IF NOT EXISTS kev_added ON kev(date_added);

CREATE TABLE IF NOT EXISTS kev_events (
  run_date TEXT NOT NULL,
  cve_id TEXT NOT NULL,
  event TEXT NOT NULL CHECK (event IN ('added', 'removed', 'changed')),
  detail TEXT,
  PRIMARY KEY (run_date, cve_id, event)
);

-- Latest full EPSS day only (about 300k+ rows), replaced as a whole when a newer day loads.
CREATE TABLE IF NOT EXISTS epss_current (
  cve_id TEXT PRIMARY KEY,
  epss REAL NOT NULL CHECK (epss BETWEEN 0 AND 1),
  percentile REAL NOT NULL CHECK (percentile BETWEEN 0 AND 1)
);

-- History is kept only for tracked CVEs (KEV entries and anything that jumped), to keep the file small.
CREATE TABLE IF NOT EXISTS epss_history (
  cve_id TEXT NOT NULL,
  score_date TEXT NOT NULL,
  epss REAL NOT NULL,
  percentile REAL NOT NULL,
  PRIMARY KEY (cve_id, score_date)
);

CREATE TABLE IF NOT EXISTS epss_days (
  score_date TEXT PRIMARY KEY,
  model_version TEXT,
  rows INTEGER NOT NULL,
  bad_rows INTEGER NOT NULL,
  n_ge_10 INTEGER NOT NULL,     -- CVEs with EPSS >= 0.10
  n_ge_50 INTEGER NOT NULL,     -- CVEs with EPSS >= 0.50
  kev_median_pct REAL,          -- median EPSS percentile of KEV entries that day
  loaded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS epss_jumps (
  score_date TEXT NOT NULL,
  cve_id TEXT NOT NULL,
  prev_epss REAL NOT NULL,
  epss REAL NOT NULL,
  prev_pct REAL NOT NULL,
  pct REAL NOT NULL,
  prev_date TEXT,               -- the day it was compared against (schema v2); usually score_date - 1
  PRIMARY KEY (score_date, cve_id)
);

CREATE TABLE IF NOT EXISTS nvd (
  cve_id TEXT PRIMARY KEY,
  published TEXT,
  last_modified TEXT,
  vuln_status TEXT,
  cvss_version TEXT,
  cvss_score REAL CHECK (cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10),
  cvss_severity TEXT,
  cvss_vector TEXT,
  cwe TEXT,
  has_kev INTEGER NOT NULL DEFAULT 0,
  ssvc_exploitation TEXT,
  ssvc_automatable TEXT,
  ssvc_technical_impact TEXT,
  fetched_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS priority (
  cve_id TEXT PRIMARY KEY,
  score REAL NOT NULL CHECK (score BETWEEN 0 AND 100),
  tier TEXT NOT NULL CHECK (tier IN ('act-now', 'next', 'watch')),
  components TEXT NOT NULL,   -- JSON: each factor's points
  flags TEXT NOT NULL,        -- JSON list, e.g. ["cvss-missing"]
  computed_on TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily (
  run_date TEXT PRIMARY KEY,
  kev_total INTEGER,
  kev_added INTEGER,
  kev_removed INTEGER,
  epss_date TEXT,
  epss_jumps INTEGER,
  act_now INTEGER,
  cvss_coverage REAL
);

CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  requests INTEGER,
  summary TEXT
);

CREATE TABLE IF NOT EXISTS sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

EXPECTED_TABLES = ("kev", "kev_events", "epss_current", "epss_history", "epss_days", "epss_jumps",
                   "nvd", "priority", "daily", "runs", "sync_state")


def connect(path: Path | str) -> sqlite3.Connection:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL" if str(path) != ":memory:" else "PRAGMA journal_mode = MEMORY")
    migrate(con)
    return con


def migrate(con: sqlite3.Connection) -> None:
    version = con.execute("PRAGMA user_version").fetchone()[0]
    if version > SCHEMA_VERSION:
        raise RuntimeError(f"database schema {version} is newer than this code ({SCHEMA_VERSION})")
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(epss_jumps)")}
    if "prev_date" not in cols:   # v1 -> v2
        con.execute("ALTER TABLE epss_jumps ADD COLUMN prev_date TEXT")
    con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    con.commit()


def get_state(con: sqlite3.Connection, key: str, default: str | None = None) -> str | None:
    row = con.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def set_state(con: sqlite3.Connection, key: str, value: str) -> None:
    con.execute("INSERT INTO sync_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


# ---------- KEV ----------

def load_kev(con: sqlite3.Connection, cat: KevCatalog, run_date: str) -> dict:
    """Upsert the catalog and record added / removed / changed events for run_date."""
    before = {r["cve_id"]: r for r in con.execute(
        "SELECT cve_id, vendor, product, ransomware, due_date, removed_on FROM kev")}
    first_load = not before
    current = {e.cve_id for e in cat.entries}
    added, changed = [], []
    with con:
        for e in cat.entries:
            old = before.get(e.cve_id)
            if old is None or old["removed_on"]:
                added.append(e.cve_id)
            elif (old["vendor"], old["product"], bool(old["ransomware"]), old["due_date"]) != (
                    e.vendor, e.product, e.ransomware, e.due_date):
                changed.append(e.cve_id)
            con.execute(
                """INSERT INTO kev(cve_id, vendor, product, name, date_added, due_date, ransomware,
                                   short_description, cwes, first_seen, last_seen, removed_on)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                   ON CONFLICT(cve_id) DO UPDATE SET vendor = excluded.vendor, product = excluded.product,
                     name = excluded.name, date_added = excluded.date_added, due_date = excluded.due_date,
                     ransomware = excluded.ransomware, short_description = excluded.short_description,
                     cwes = excluded.cwes, last_seen = excluded.last_seen, removed_on = NULL""",
                (e.cve_id, e.vendor, e.product, e.name, e.date_added, e.due_date, int(e.ransomware),
                 e.short_description, json.dumps(e.cwes), run_date, run_date))
        removed = [c for c, r in before.items() if c not in current and not r["removed_on"]]
        for c in removed:
            con.execute("UPDATE kev SET removed_on = ? WHERE cve_id = ?", (run_date, c))
        # On the very first load every entry is "added"; that is a backfill, not news, so no events.
        if not first_load:
            for c in added:
                con.execute("INSERT OR IGNORE INTO kev_events VALUES (?, ?, 'added', NULL)", (run_date, c))
            for c in removed:
                con.execute("INSERT OR IGNORE INTO kev_events VALUES (?, ?, 'removed', NULL)", (run_date, c))
            for c in changed:
                con.execute("INSERT OR IGNORE INTO kev_events VALUES (?, ?, 'changed', NULL)", (run_date, c))
        set_state(con, "kev_version", cat.version)
    return {"total": len(current), "added": [] if first_load else added, "removed": removed,
            "changed": changed, "first_load": first_load}


# ---------- EPSS ----------

JUMP_ABS = 0.10       # EPSS rose by at least 10 points of probability, or
JUMP_RATIO = 2.0      # at least doubled while ending at or above
JUMP_FLOOR = 0.05     # 5 percent probability


def is_jump(prev: float, cur: float) -> bool:
    if cur - prev >= JUMP_ABS:
        return True
    return cur >= JUMP_FLOOR and prev > 0 and cur / prev >= JUMP_RATIO


SHIFT_JUMP_FACTOR = 10      # a day with 10x the usual number of jumps ...
SHIFT_JUMP_MIN = 200        # ... and at least 200 of them, or
SHIFT_COUNT_CHANGE = 0.05   # the count of CVEs at EPSS >= 0.10 moved 5% or more in one day


def epss_shift_days(con: sqlite3.Connection) -> dict[str, str]:
    """Days where EPSS moved as a whole (an upstream data or model change), not CVE by CVE.

    Returns {score_date: reason}. Jumps on these days are kept but do not pull CVEs into the ranking."""
    days = con.execute(
        """SELECT d.score_date, d.n_ge_10, COUNT(j.cve_id) AS jumps FROM epss_days d
           LEFT JOIN epss_jumps j ON j.score_date = d.score_date GROUP BY d.score_date ORDER BY d.score_date"""
    ).fetchall()
    out: dict[str, str] = {}
    for i in range(1, len(days)):
        d, n10, jumps = days[i]
        prev_n10 = days[i - 1][1]
        window = [x[2] for x in days[max(1, i - 14):i]]
        median = statistics.median(window) if window else None
        if prev_n10 and abs(n10 - prev_n10) / prev_n10 >= SHIFT_COUNT_CHANGE:
            out[d] = f"CVEs at EPSS >= 10% went {prev_n10} -> {n10} in one day"
        elif median is not None and jumps >= SHIFT_JUMP_MIN and jumps >= SHIFT_JUMP_FACTOR * max(median, 1):
            out[d] = f"{jumps} jumps vs a median of {median:g}"
    return out


def load_epss(con: sqlite3.Connection, day: EpssDay, loaded_at: str) -> dict:
    """Load one EPSS day. Older-than-current days only add stats and history; never overwrite newer data."""
    if con.execute("SELECT 1 FROM epss_days WHERE score_date = ?", (day.score_date,)).fetchone():
        return {"score_date": day.score_date, "skipped": True, "jumps": 0}
    current_date = get_state(con, "epss_date")
    kev_ids = {r[0] for r in con.execute("SELECT cve_id FROM kev WHERE removed_on IS NULL")}
    scores = {c: (e, p) for c, e, p in day.rows}
    jumps = 0
    with con:
        newer = current_date is None or day.score_date > current_date
        if newer:
            if current_date is not None:
                prev = {r[0]: (r[1], r[2]) for r in con.execute("SELECT cve_id, epss, percentile FROM epss_current")}
                jump_rows = [(day.score_date, c, prev[c][0], e, prev[c][1], p, current_date)
                             for c, (e, p) in scores.items() if c in prev and is_jump(prev[c][0], e)]
                con.executemany("INSERT OR IGNORE INTO epss_jumps (score_date, cve_id, prev_epss, epss, prev_pct, "
                                "pct, prev_date) VALUES (?, ?, ?, ?, ?, ?, ?)", jump_rows)
                jumps = len(jump_rows)
            con.execute("DELETE FROM epss_current")
            con.executemany("INSERT INTO epss_current VALUES (?, ?, ?)", day.rows)
            set_state(con, "epss_date", day.score_date)
        tracked = kev_ids | {r[0] for r in con.execute("SELECT DISTINCT cve_id FROM epss_jumps")}
        con.executemany("INSERT OR IGNORE INTO epss_history VALUES (?, ?, ?, ?)",
                        [(c, day.score_date, scores[c][0], scores[c][1]) for c in tracked if c in scores])
        kev_pcts = sorted(scores[c][1] for c in kev_ids if c in scores)
        median = statistics.median(kev_pcts) if kev_pcts else None
        con.execute("INSERT INTO epss_days VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (
            day.score_date, day.model_version, len(day.rows), day.bad_rows,
            sum(1 for _, e, _ in day.rows if e >= 0.10), sum(1 for _, e, _ in day.rows if e >= 0.50),
            median, loaded_at))
    return {"score_date": day.score_date, "skipped": False, "jumps": jumps, "became_current": newer}


# ---------- NVD ----------

def upsert_nvd(con: sqlite3.Connection, records: list[NvdRecord], fetched_at: str) -> int:
    with con:
        con.executemany(
            """INSERT INTO nvd VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(cve_id) DO UPDATE SET published = excluded.published,
                 last_modified = excluded.last_modified, vuln_status = excluded.vuln_status,
                 cvss_version = excluded.cvss_version, cvss_score = excluded.cvss_score,
                 cvss_severity = excluded.cvss_severity, cvss_vector = excluded.cvss_vector, cwe = excluded.cwe,
                 has_kev = excluded.has_kev, ssvc_exploitation = excluded.ssvc_exploitation,
                 ssvc_automatable = excluded.ssvc_automatable, ssvc_technical_impact = excluded.ssvc_technical_impact,
                 fetched_at = excluded.fetched_at
               WHERE excluded.last_modified IS NULL OR nvd.last_modified IS NULL
                  OR excluded.last_modified >= nvd.last_modified""",
            [(r.cve_id, r.published, r.last_modified, r.vuln_status, r.cvss_version, r.cvss_score,
              r.cvss_severity, r.cvss_vector, r.cwe, int(r.has_kev), r.ssvc_exploitation, r.ssvc_automatable,
              r.ssvc_technical_impact, fetched_at) for r in records])
    return len(records)
