"""Write the static site: copy the HTML shell and emit compact JSON the pages read."""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

from . import __version__, db, score
from .quality import Check, summarize

SITE_SRC = Path(__file__).resolve().parent.parent / "site"
NON_KEV_LIMIT = 3000      # cap the searchable table so the page stays light; KEV rows are always included
JUMPS_LIMIT = 150


def _write(out: Path, name: str, obj) -> int:
    data = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
    (out / name).write_text(data, encoding="utf-8")
    return len(data)


def priority_rows(con: sqlite3.Connection) -> list[dict]:
    rows = con.execute(
        """SELECT p.cve_id, p.score, p.tier, p.components, p.flags, k.vendor, k.product, k.name, k.date_added,
                  k.ransomware, k.cve_id IS NOT NULL AND k.removed_on IS NULL AS kev, e.epss, e.percentile,
                  n.cvss_score, n.cvss_severity, n.cvss_version, n.cwe, n.published, n.ssvc_automatable,
                  n.ssvc_technical_impact
           FROM priority p LEFT JOIN kev k USING (cve_id) LEFT JOIN epss_current e USING (cve_id)
           LEFT JOIN nvd n USING (cve_id) ORDER BY p.score DESC, p.cve_id""").fetchall()
    out, non_kev = [], 0
    for r in rows:
        if not r["kev"]:
            non_kev += 1
            if non_kev > NON_KEV_LIMIT:
                continue
        out.append({
            "id": r["cve_id"], "s": r["score"], "t": r["tier"], "c": json.loads(r["components"]),
            "f": json.loads(r["flags"]), "v": r["vendor"], "p": r["product"], "n": r["name"],
            "a": r["date_added"], "rw": bool(r["ransomware"]), "k": bool(r["kev"]),
            "e": r["epss"], "pc": r["percentile"], "cv": r["cvss_score"], "sv": r["cvss_severity"],
            "cvv": r["cvss_version"], "cwe": r["cwe"], "pub": (r["published"] or "")[:10] or None,
            "au": r["ssvc_automatable"], "ti": r["ssvc_technical_impact"],
        })
    return out


def trends(con: sqlite3.Connection) -> dict:
    monthly = [{"m": r[0], "n": r[1], "rw": r[2]} for r in con.execute(
        """SELECT substr(date_added, 1, 7) AS m, COUNT(*), SUM(ransomware) FROM kev
           WHERE removed_on IS NULL GROUP BY m ORDER BY m""")]
    epss = [dict(r) for r in con.execute(
        "SELECT score_date AS d, rows, n_ge_10, n_ge_50, kev_median_pct FROM epss_days ORDER BY score_date")]
    daily = [dict(r) for r in con.execute("SELECT * FROM daily ORDER BY run_date")]
    shifts = db.epss_shift_days(con)
    for e in epss:
        e["shift"] = shifts.get(e["d"])
    jumps_by_day = [{"d": r[0], "n": r[1], "shift": shifts.get(r[0])} for r in con.execute(
        "SELECT score_date, COUNT(*) FROM epss_jumps GROUP BY score_date ORDER BY score_date")]
    return {"kev_monthly": monthly, "epss_days": epss, "daily": daily, "jumps_by_day": jumps_by_day}


def changes(con: sqlite3.Connection, today: date) -> dict:
    since = (today - timedelta(days=30)).isoformat()
    new_kev = [dict(r) for r in con.execute(
        """SELECT k.cve_id AS id, k.vendor AS v, k.product AS p, k.date_added AS a, k.ransomware AS rw,
                  p.score AS s, p.tier AS t FROM kev k LEFT JOIN priority p USING (cve_id)
           WHERE k.date_added >= ? AND k.removed_on IS NULL ORDER BY k.date_added DESC, k.cve_id""", (since,))]
    events = [dict(r) for r in con.execute(
        "SELECT run_date AS d, cve_id AS id, event AS ev FROM kev_events WHERE run_date >= ? "
        "ORDER BY run_date DESC, cve_id", (since,))]
    epss_date = db.get_state(con, "epss_date")
    jumps = [dict(r) for r in con.execute(
        """SELECT j.cve_id AS id, j.prev_epss AS pe, j.epss AS e, j.prev_pct AS pp, j.pct AS pc,
                  k.cve_id IS NOT NULL AND k.removed_on IS NULL AS k, k.vendor AS v, p.score AS s,
                  j.prev_date AS pd
           FROM epss_jumps j LEFT JOIN kev k USING (cve_id) LEFT JOIN priority p USING (cve_id)
           WHERE j.score_date = ? ORDER BY (j.epss - j.prev_epss) DESC LIMIT ?""", (epss_date, JUMPS_LIMIT))]
    total_jumps = con.execute("SELECT COUNT(*) FROM epss_jumps WHERE score_date = ?", (epss_date,)).fetchone()[0]
    return {"since": since, "new_kev": new_kev, "events": events, "epss_date": epss_date,
            "jumps": jumps, "jumps_total": total_jumps, "shift": db.epss_shift_days(con).get(epss_date)}


def vendors(con: sqlite3.Connection, today: date) -> list[dict]:
    since = (today - timedelta(days=score.VENDOR_WINDOW_DAYS)).isoformat()
    rows = con.execute(
        """SELECT k.vendor, k.product, k.cve_id, k.date_added, k.ransomware, p.score, p.tier
           FROM kev k LEFT JOIN priority p USING (cve_id) WHERE k.removed_on IS NULL""").fetchall()
    agg: dict[str, dict] = defaultdict(lambda: {"n": 0, "recent": 0, "rw": 0, "act": 0, "scores": [],
                                                "products": defaultdict(int), "last": ""})
    for r in rows:
        a = agg[r["vendor"]]
        a["n"] += 1
        a["recent"] += r["date_added"] >= since
        a["rw"] += r["ransomware"]
        a["act"] += r["tier"] == "act-now"
        a["products"][r["product"]] += 1
        a["last"] = max(a["last"], r["date_added"])
        if r["score"] is not None:
            a["scores"].append(r["score"])
    out = []
    for v, a in agg.items():
        top_products = sorted(a["products"].items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        out.append({"v": v, "n": a["n"], "recent": a["recent"], "rw": a["rw"], "act": a["act"], "last": a["last"],
                    "mean": round(sum(a["scores"]) / len(a["scores"]), 1) if a["scores"] else None,
                    "products": [{"p": p, "n": n} for p, n in top_products]})
    out.sort(key=lambda x: (-x["n"], x["v"]))
    return out


HISTORY_TOP = 300         # EPSS history is exported for the top-scored CVEs plus every CVE that jumped lately


def epss_history(con: sqlite3.Connection, today: date) -> dict[str, list]:
    """{cve: [[date, epss, percentile], ...]} for the top of the list and recent jumpers."""
    since = (today - timedelta(days=30)).isoformat()
    ids = [r[0] for r in con.execute(
        """SELECT cve_id FROM (SELECT cve_id FROM priority ORDER BY score DESC, cve_id LIMIT ?)
           UNION SELECT cve_id FROM epss_jumps WHERE score_date >= ?""", (HISTORY_TOP, since))]
    out: dict[str, list] = {}
    for cve in sorted(ids):
        pts = con.execute("SELECT score_date, epss, percentile FROM epss_history WHERE cve_id = ? "
                          "AND score_date >= ? ORDER BY score_date", (cve, (today - timedelta(days=90)).isoformat()))
        out[cve] = [[d, round(e, 5), round(p, 5)] for d, e, p in pts]
    return out


def export_site(con: sqlite3.Connection, out: Path, today: date, checks: list[Check], run_info: dict) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    for f in SITE_SRC.iterdir():
        if f.is_file():
            shutil.copy2(f, out / f.name)
    data = out / "data"
    data.mkdir(exist_ok=True)
    prio = priority_rows(con)
    tiers = {t: con.execute("SELECT COUNT(*) FROM priority WHERE tier = ?", (t,)).fetchone()[0]
             for t in ("act-now", "next", "watch")}
    ch = changes(con, today)
    summary = {
        "generated": run_info.get("finished") or today.isoformat(),
        "version": __version__,
        "kev_version": db.get_state(con, "kev_version"),
        "epss_date": db.get_state(con, "epss_date"),
        "nvd_cursor": db.get_state(con, "nvd_cursor"),
        "kev_total": con.execute("SELECT COUNT(*) FROM kev WHERE removed_on IS NULL").fetchone()[0],
        "kev_ransomware": con.execute("SELECT COUNT(*) FROM kev WHERE removed_on IS NULL AND ransomware = 1")
                             .fetchone()[0],
        "kev_new_30d": len(ch["new_kev"]),
        "kev_new_7d": sum(1 for r in ch["new_kev"] if r["a"] >= (today - timedelta(days=7)).isoformat()),
        "jumps_today": ch["jumps_total"],
        "ranked": sum(tiers.values()),
        "tiers": tiers,
        "epss_rows": con.execute("SELECT COUNT(*) FROM epss_current").fetchone()[0],
        "nvd_rows": con.execute("SELECT COUNT(*) FROM nvd").fetchone()[0],
        "weights": score.WEIGHTS,
        "thresholds": {"act_now": score.TIER_ACT_NOW, "next": score.TIER_NEXT,
                       "universe_epss_pct": score.UNIVERSE_EPSS_PCT,
                       "recency_half_life_days": score.RECENCY_HALF_LIFE_DAYS,
                       "vendor_window_days": score.VENDOR_WINDOW_DAYS, "vendor_saturation": score.VENDOR_SATURATION,
                       "cvss_missing_impute": score.CVSS_MISSING_IMPUTE,
                       "jump_abs": db.JUMP_ABS, "jump_ratio": db.JUMP_RATIO, "jump_floor": db.JUMP_FLOOR},
        "quality": summarize(checks)["counts"],
        "run": run_info,
    }
    sizes = {
        "summary.json": _write(data, "summary.json", summary),
        "priority.json": _write(data, "priority.json", prio),
        "trends.json": _write(data, "trends.json", trends(con)),
        "changes.json": _write(data, "changes.json", ch),
        "vendors.json": _write(data, "vendors.json", vendors(con, today)),
        "quality.json": _write(data, "quality.json", summarize(checks)),
        "history.json": _write(data, "history.json", epss_history(con, today)),
    }
    return {"out": str(out), "rows": len(prio), "bytes": sizes}
