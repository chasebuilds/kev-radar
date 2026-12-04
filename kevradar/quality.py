"""Data-quality checks: schema, null rates, freshness and feed drift. Results go to JSON and a Markdown run summary."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import date

from . import db

PASS, WARN, FAIL = "pass", "warn", "fail"


@dataclass
class Check:
    name: str
    status: str
    value: str
    expect: str
    detail: str = ""


def _ratio(con, sql: str, params=()) -> float | None:
    row = con.execute(sql, params).fetchone()
    return None if row is None or row[0] is None else float(row[0])


def _level(value: float | None, warn: float, fail: float, higher_is_worse: bool = True) -> str:
    if value is None:
        return FAIL
    if higher_is_worse:
        return FAIL if value > fail else WARN if value > warn else PASS
    return FAIL if value < fail else WARN if value < warn else PASS


def run_checks(con: sqlite3.Connection, today: date) -> list[Check]:
    out: list[Check] = []

    # Schema
    tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    missing = [t for t in db.EXPECTED_TABLES if t not in tables]
    out.append(Check("schema: tables present", FAIL if missing else PASS, f"{len(tables)} tables",
                     "all expected tables", ", ".join(missing)))
    ver = con.execute("PRAGMA user_version").fetchone()[0]
    out.append(Check("schema: version", PASS if ver == db.SCHEMA_VERSION else FAIL, str(ver), str(db.SCHEMA_VERSION)))
    integ = con.execute("PRAGMA quick_check").fetchone()[0]
    out.append(Check("schema: sqlite quick_check", PASS if integ == "ok" else FAIL, integ, "ok"))

    # Volume
    kev_total = con.execute("SELECT COUNT(*) FROM kev WHERE removed_on IS NULL").fetchone()[0]
    out.append(Check("kev: row count", FAIL if kev_total < 1000 else PASS, str(kev_total), ">= 1000",
                     "the catalog had 1,000+ entries by 2023; fewer means a truncated or wrong file"))

    # Null / empty rates on KEV
    for col, warn, fail in (("vendor", 0.0, 0.01), ("product", 0.0, 0.01), ("due_date", 0.01, 0.05),
                            ("short_description", 0.0, 0.02)):
        r = _ratio(con, f"SELECT AVG(CASE WHEN {col} IS NULL OR {col} = '' THEN 1.0 ELSE 0.0 END) "
                        "FROM kev WHERE removed_on IS NULL")
        out.append(Check(f"kev: null rate {col}", _level(r, warn, fail), f"{(r or 0):.2%}", f"<= {warn:.0%}"))

    # Coverage across feeds
    r = _ratio(con, """SELECT AVG(CASE WHEN e.cve_id IS NULL THEN 0.0 ELSE 1.0 END)
                       FROM kev k LEFT JOIN epss_current e USING (cve_id) WHERE k.removed_on IS NULL""")
    out.append(Check("join: KEV entries with an EPSS score", _level(r, 0.98, 0.90, higher_is_worse=False),
                     f"{(r or 0):.2%}", ">= 98%", "brand-new CVEs can lag a day in EPSS"))
    r = _ratio(con, """SELECT AVG(CASE WHEN n.cvss_score IS NULL THEN 0.0 ELSE 1.0 END)
                       FROM kev k LEFT JOIN nvd n USING (cve_id) WHERE k.removed_on IS NULL""")
    out.append(Check("join: KEV entries with a CVSS score", _level(r, 0.95, 0.80, higher_is_worse=False),
                     f"{(r or 0):.2%}", ">= 95%", "missing CVSS is imputed at 5.0 and flagged"))
    r = _ratio(con, """SELECT AVG(CASE WHEN n.cvss_score IS NULL THEN 0.0 ELSE 1.0 END)
                       FROM priority p LEFT JOIN nvd n USING (cve_id)""")
    out.append(Check("join: ranked CVEs with a CVSS score", _level(r, 0.60, 0.10, higher_is_worse=False),
                     f"{(r or 0):.2%}", ">= 60%",
                     "non-KEV CVEs are filled in by a capped number of NVD lookups per day"))

    # Freshness
    epss_date = db.get_state(con, "epss_date")
    age = (today - date.fromisoformat(epss_date)).days if epss_date else None
    out.append(Check("fresh: EPSS score date", _level(age, 2, 5) if age is not None else FAIL,
                     epss_date or "none", "<= 2 days old"))
    cursor = db.get_state(con, "nvd_cursor")
    age = (today - date.fromisoformat(cursor[:10])).days if cursor else None
    out.append(Check("fresh: NVD sync cursor", _level(age, 2, 7) if age is not None else FAIL,
                     cursor or "none", "<= 2 days old"))

    # Drift
    drift = json.loads(db.get_state(con, "kev_drift", '{"unknown": [], "missing": []}'))
    status = FAIL if drift["missing"] else WARN if drift["unknown"] else PASS
    out.append(Check("drift: KEV fields", status, f"+{len(drift['unknown'])} / -{len(drift['missing'])}",
                     "no added or missing fields",
                     "; ".join(filter(None, [("new: " + ", ".join(drift["unknown"])) if drift["unknown"] else "",
                                             ("gone: " + ", ".join(drift["missing"])) if drift["missing"] else ""]))))
    days = con.execute("SELECT score_date, rows, bad_rows, model_version FROM epss_days "
                       "ORDER BY score_date DESC LIMIT 2").fetchall()
    if days:
        out.append(Check("drift: EPSS bad rows", PASS if days[0]["bad_rows"] == 0 else WARN,
                         str(days[0]["bad_rows"]), "0"))
    if len(days) == 2:
        change = (days[0]["rows"] - days[1]["rows"]) / days[1]["rows"]
        out.append(Check("drift: EPSS row count day over day", _level(abs(change), 0.02, 0.10),
                         f"{change:+.2%}", "within 2%", f"{days[1]['rows']} -> {days[0]['rows']}"))
        same = days[0]["model_version"] == days[1]["model_version"]
        out.append(Check("drift: EPSS model version", PASS if same else WARN, days[0]["model_version"] or "?",
                         "unchanged", "" if same else f"was {days[1]['model_version']}: scores may shift"))
    removed = con.execute("SELECT COUNT(*) FROM kev_events WHERE event = 'removed' AND run_date = ?",
                          (today.isoformat(),)).fetchone()[0]
    out.append(Check("drift: KEV removals today", PASS if removed == 0 else WARN, str(removed), "0",
                     "CISA rarely removes entries; a removal is worth a look"))
    epss_now = db.get_state(con, "epss_date")
    shifts = db.epss_shift_days(con)
    out.append(Check("drift: EPSS feed-wide shift", WARN if epss_now in shifts else PASS,
                     shifts.get(epss_now, "none"), "no shift on the latest day",
                     f"{len(shifts)} shift day(s) loaded: " + ", ".join(sorted(shifts)) if shifts else ""))
    # Count jumps per loaded day (zero-jump days included), newest first.
    jumps = con.execute("SELECT d.score_date, COUNT(j.cve_id) FROM epss_days d LEFT JOIN epss_jumps j "
                        "ON j.score_date = d.score_date GROUP BY d.score_date ORDER BY d.score_date DESC "
                        "LIMIT 15").fetchall()[:-1]   # the oldest loaded day has nothing to compare against
    if len(jumps) >= 4:
        latest = jumps[0][1]
        hist = sorted(j[1] for j in jumps[1:])
        median = hist[len(hist) // 2]
        ratio = latest / median if median else 0
        out.append(Check("drift: EPSS jump volume", PASS if ratio <= 10 else WARN, str(latest),
                         f"<= 10x the median ({median})", "a spike can mean a model update, not a threat change"))
    return out


def summarize(checks: list[Check]) -> dict:
    counts = {s: sum(1 for c in checks if c.status == s) for s in (PASS, WARN, FAIL)}
    return {"counts": counts, "ok": counts[FAIL] == 0, "checks": [asdict(c) for c in checks]}


ICON = {PASS: "PASS", WARN: "WARN", FAIL: "FAIL"}


def to_markdown(checks: list[Check], header: dict | None = None) -> str:
    s = summarize(checks)
    lines = ["## kev-radar data quality", ""]
    if header:
        lines += [f"- **{k}:** {v}" for k, v in header.items()] + [""]
    lines += [f"{s['counts'][PASS]} pass, {s['counts'][WARN]} warn, {s['counts'][FAIL]} fail", "",
              "| Status | Check | Value | Expected | Note |", "|---|---|---|---|---|"]
    order = {FAIL: 0, WARN: 1, PASS: 2}
    for c in sorted(checks, key=lambda c: order[c.status]):
        note = c.detail.replace("|", "/")
        lines.append(f"| {ICON[c.status]} | {c.name} | {c.value} | {c.expect} | {note} |")
    return "\n".join(lines) + "\n"


def changes_markdown(con: sqlite3.Connection, today: date, limit: int = 10) -> str:
    """Short digest for the run summary: today's KEV events, the biggest EPSS jumps, and the top of the list."""
    lines = ["## What changed", ""]
    events = con.execute(
        """SELECT e.cve_id, e.event, k.vendor, k.product FROM kev_events e LEFT JOIN kev k USING (cve_id)
           WHERE e.run_date = ? AND e.event IN ('added', 'removed') ORDER BY e.event, e.cve_id""",
        (today.isoformat(),)).fetchall()
    lines.append(f"**KEV events this run:** {len(events)}")
    lines += [f"- {r['event']}: {r['cve_id']} ({r['vendor']} {r['product']})" for r in events[:limit]]
    epss_date = db.get_state(con, "epss_date")
    jumps = con.execute(
        """SELECT cve_id, prev_epss, epss FROM epss_jumps WHERE score_date = ?
           ORDER BY epss - prev_epss DESC, cve_id LIMIT ?""", (epss_date, limit)).fetchall()
    lines += ["", f"**Biggest EPSS jumps on {epss_date}:** {len(jumps)} shown"]
    lines += [f"- {r['cve_id']}: {r['prev_epss']:.1%} -> {r['epss']:.1%}" for r in jumps]
    top = con.execute("SELECT cve_id, score FROM priority ORDER BY score DESC, cve_id LIMIT ?", (limit,)).fetchall()
    lines += ["", "**Top of the list:**"] + [f"{i}. {r['cve_id']} ({r['score']:.1f})" for i, r in enumerate(top, 1)]
    return "\n".join(lines) + "\n"
