"""The priority score. Every factor is bounded, every weight is a named constant, and the docs quote these.

score = KEV 35 + ransomware 5 + EPSS 25 (half percentile, half probability)
      + CVSS 15 + exploit recency 10 + vendor history 10   (max 100)
"""

from __future__ import annotations

import json
import math
import sqlite3
from dataclasses import dataclass, field
from datetime import date

from . import db

W_KEV = 35.0
W_RANSOMWARE = 5.0
W_EPSS = 25.0
W_CVSS = 15.0
W_RECENCY = 10.0
W_VENDOR = 10.0
WEIGHTS = {"kev": W_KEV, "ransomware": W_RANSOMWARE, "epss": W_EPSS, "cvss": W_CVSS,
           "recency": W_RECENCY, "vendor": W_VENDOR}

RECENCY_HALF_LIFE_DAYS = 180     # an exploit added to KEV 180 days ago gets half the recency points
VENDOR_WINDOW_DAYS = 730         # vendor history counts KEV additions in the last two years
VENDOR_SATURATION = 25           # this many recent KEV entries earns the full vendor points
CVSS_MISSING_IMPUTE = 5.0        # unknown CVSS counts as a middling 5.0, and the row is flagged

TIER_ACT_NOW = 85.0
TIER_NEXT = 70.0

UNIVERSE_EPSS_PCT = 0.99         # non-KEV CVEs enter the ranking at or above this EPSS percentile


@dataclass
class Inputs:
    cve_id: str
    in_kev: bool = False
    ransomware: bool = False
    epss: float | None = None
    epss_pct: float | None = None
    cvss: float | None = None
    date_added: str | None = None
    vendor_recent_kev: int = 0


@dataclass
class Scored:
    cve_id: str
    score: float
    tier: str
    components: dict[str, float]
    flags: list[str] = field(default_factory=list)


def recency_factor(date_added: str | None, today: date) -> float:
    if not date_added:
        return 0.0
    age = max(0, (today - date.fromisoformat(date_added)).days)
    return 0.5 ** (age / RECENCY_HALF_LIFE_DAYS)


def vendor_factor(recent_kev: int) -> float:
    if recent_kev <= 0:
        return 0.0
    return min(1.0, math.log1p(recent_kev) / math.log1p(VENDOR_SATURATION))


def tier_for(score: float) -> str:
    if score >= TIER_ACT_NOW:
        return "act-now"
    if score >= TIER_NEXT:
        return "next"
    return "watch"


def score_one(x: Inputs, today: date) -> Scored:
    flags = []
    cvss = x.cvss
    if cvss is None:
        cvss = CVSS_MISSING_IMPUTE
        flags.append("cvss-missing")
    if x.epss_pct is None:
        flags.append("epss-missing")
    comp = {
        "kev": W_KEV if x.in_kev else 0.0,
        "ransomware": W_RANSOMWARE if x.in_kev and x.ransomware else 0.0,
        "epss": W_EPSS * (0.5 * (x.epss_pct or 0.0) + 0.5 * (x.epss or 0.0)),
        "cvss": W_CVSS * max(0.0, min(10.0, cvss)) / 10.0,
        "recency": W_RECENCY * recency_factor(x.date_added, today) if x.in_kev else 0.0,
        "vendor": W_VENDOR * vendor_factor(x.vendor_recent_kev) if x.in_kev else 0.0,
    }
    comp = {k: round(v, 2) for k, v in comp.items()}
    total = round(min(100.0, sum(comp.values())), 2)
    return Scored(x.cve_id, total, tier_for(total), comp, flags)


def gather_inputs(con: sqlite3.Connection, today: date) -> list[Inputs]:
    """KEV entries, plus non-KEV CVEs in the top EPSS percentile, plus anything that jumped in the last 7 days."""
    since = date.fromordinal(today.toordinal() - VENDOR_WINDOW_DAYS).isoformat()
    vendor_counts = {r[0]: r[1] for r in con.execute(
        "SELECT vendor, COUNT(*) FROM kev WHERE removed_on IS NULL AND date_added >= ? GROUP BY vendor", (since,))}
    jump_since = date.fromordinal(today.toordinal() - 7).isoformat()
    shift = json.dumps(sorted(db.epss_shift_days(con)))
    rows = con.execute(
        """WITH universe AS (
             SELECT cve_id FROM kev WHERE removed_on IS NULL
             UNION SELECT cve_id FROM epss_current WHERE percentile >= ?
             UNION SELECT cve_id FROM epss_jumps WHERE score_date >= ?
                   AND score_date NOT IN (SELECT value FROM json_each(?)))
           SELECT u.cve_id, k.cve_id IS NOT NULL AND k.removed_on IS NULL AS in_kev,
                  k.ransomware AND k.removed_on IS NULL AS ransomware, k.date_added,
                  k.vendor, e.epss, e.percentile, n.cvss_score
           FROM universe u
           LEFT JOIN kev k ON k.cve_id = u.cve_id
           LEFT JOIN epss_current e ON e.cve_id = u.cve_id
           LEFT JOIN nvd n ON n.cve_id = u.cve_id""", (UNIVERSE_EPSS_PCT, jump_since, shift)).fetchall()
    return [Inputs(cve_id=r["cve_id"], in_kev=bool(r["in_kev"]), ransomware=bool(r["ransomware"]),
                   epss=r["epss"], epss_pct=r["percentile"], cvss=r["cvss_score"], date_added=r["date_added"],
                   vendor_recent_kev=vendor_counts.get(r["vendor"], 0) if r["vendor"] else 0) for r in rows]


def rescore(con: sqlite3.Connection, today: date) -> list[Scored]:
    scored = [score_one(x, today) for x in gather_inputs(con, today)]
    with con:
        con.execute("DELETE FROM priority")
        con.executemany("INSERT INTO priority VALUES (?, ?, ?, ?, ?, ?)", [
            (s.cve_id, s.score, s.tier, json.dumps(s.components), json.dumps(s.flags), today.isoformat())
            for s in scored])
    return scored
