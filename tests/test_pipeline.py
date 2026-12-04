"""End to end with canned feeds: two daily runs, then checks and the site export."""

import json
from datetime import UTC, date, datetime

from kevradar import db, export, feeds, pipeline, quality, score
from kevradar.net import RateLimiter

from .conftest import FakeFetcher, epss_csv, kev_doc, kev_entry

NO_WAIT = RateLimiter(0, sleep=lambda s: None)


def make_kev(extra=()):
    base = [kev_entry(f"CVE-2026-{i:04d}", vendor="Acme" if i % 2 else "Globex", added=f"2026-{(i % 11) + 1:02d}-01",
                      ransomware="Known" if i % 5 == 0 else "Unknown") for i in range(1, 1101)]
    return kev_doc(base + list(extra))


def epss_rows(bump=None):
    rows = [(f"CVE-2026-{i:04d}", 0.02, 0.6) for i in range(1, 1101)] + [("CVE-2025-9999", 0.8, 0.999)]
    if bump:
        rows = [(c, bump.get(c, e), p) for c, e, p in rows]
    return rows


def nvd_routes(nvd_page_bytes):
    single = json.dumps({"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}).encode()
    return {
        feeds.NVD_URL + "?hasKev*": nvd_page_bytes,
        feeds.NVD_URL + "?lastModStartDate*": nvd_page_bytes,
        feeds.NVD_URL + "?cveId*": single,
    }


def test_two_day_run(con, nvd_page_bytes, tmp_path):
    day1, day2 = date(2026, 12, 3), date(2026, 12, 4)
    f1 = FakeFetcher({feeds.KEV_URL: make_kev(),
                      feeds.epss_url(day1): epss_csv("2026-12-03", epss_rows()),
                      feeds.epss_url(date(2026, 12, 2)): epss_csv("2026-12-02", epss_rows()),
                      **nvd_routes(nvd_page_bytes)})
    r = pipeline.refresh_kev(con, f1, day1.isoformat())
    assert r["first_load"] and r["total"] == 1100
    e = pipeline.refresh_epss(con, f1, day1, days=2)
    assert e["loaded"] == ["2026-12-02", "2026-12-03"] and e["jumps"] == 0
    n = pipeline.refresh_nvd(con, f1, datetime(2026, 12, 3, 15, tzinfo=UTC), budget=3, limiter=NO_WAIT)
    assert n["mode"] == "kev-bootstrap" and n["lookups"] == 3
    assert len(json.loads(db.get_state(con, "nvd_not_found"))) == 3
    score.rescore(con, day1)
    d1 = pipeline.record_daily(con, day1.isoformat())
    assert d1["kev_added"] == 0 and d1["kev_total"] == 1100

    # Day 2: one KEV addition and one EPSS jump. Today's EPSS file is not out yet, so it falls back a day.
    f2 = FakeFetcher({feeds.KEV_URL: make_kev([kev_entry("CVE-2026-5000", vendor="Initech", added="2026-12-04")]),
                      feeds.epss_url(day2): epss_csv("2026-12-04", epss_rows({"CVE-2026-0007": 0.4})),
                      **nvd_routes(nvd_page_bytes)})
    pipeline.refresh_kev(con, f2, day2.isoformat())
    e2 = pipeline.refresh_epss(con, f2, day2, days=2)
    assert e2["loaded"] == ["2026-12-04"] and e2["jumps"] == 1
    n2 = pipeline.refresh_nvd(con, f2, datetime(2026, 12, 4, 15, tzinfo=UTC), budget=2, limiter=NO_WAIT)
    assert n2["mode"] == "incremental"
    assert any("lastModStartDate=2026-12-03T14:00:00.000Z" in u for u in f2.calls)   # 1 h overlap
    # The not-found list is not retried.
    retried = [u for u in f2.calls if "cveId=" in u]
    assert not set(retried) & {u for u in f1.calls if "cveId=" in u}
    score.rescore(con, day2)
    d2 = pipeline.record_daily(con, day2.isoformat())
    assert d2["kev_added"] == 1 and d2["epss_jumps"] == 1 and d2["epss_date"] == "2026-12-04"

    checks = quality.run_checks(con, day2)
    by = {c.name: c for c in checks}
    assert by["kev: row count"].status == quality.PASS
    assert by["drift: EPSS row count day over day"].status == quality.PASS
    assert by["fresh: EPSS score date"].status == quality.PASS
    assert by["join: KEV entries with a CVSS score"].status == quality.FAIL   # fixture has 2 NVD records
    md = quality.to_markdown(checks)
    assert md.index("FAIL") < md.index("PASS")
    digest = quality.changes_markdown(con, day2)
    assert "added: CVE-2026-5000 (Initech Widget)" in digest
    assert "CVE-2026-0007: 2.0% -> 40.0%" in digest

    out = export.export_site(con, tmp_path / "site", day2, checks, {"finished": "2026-12-04T15:00:00.000Z"})
    data = tmp_path / "site" / "data"
    summary = json.loads((data / "summary.json").read_text(encoding="utf-8"))
    assert summary["kev_total"] == 1101 and summary["jumps_today"] == 1
    assert summary["weights"] == score.WEIGHTS
    prio = json.loads((data / "priority.json").read_text(encoding="utf-8"))
    assert len(prio) == out["rows"] == 1102
    assert prio == sorted(prio, key=lambda r: (-r["s"], r["id"]))
    changes = json.loads((data / "changes.json").read_text(encoding="utf-8"))
    assert [j["id"] for j in changes["jumps"]] == ["CVE-2026-0007"]
    assert {"d": "2026-12-04", "id": "CVE-2026-5000", "ev": "added"} in changes["events"]
    vendors = json.loads((data / "vendors.json").read_text(encoding="utf-8"))
    assert {v["v"] for v in vendors} == {"Acme", "Globex", "Initech"}
    hist = json.loads((data / "history.json").read_text(encoding="utf-8"))
    assert [p[0] for p in hist["CVE-2026-0007"]] == ["2026-12-02", "2026-12-03", "2026-12-04"]
    assert hist["CVE-2026-0007"][-1][1] == 0.4
    assert (tmp_path / "site" / "index.html").exists()
    assert (tmp_path / "site" / "methodology.html").exists()


def test_epss_falls_back_when_today_missing(con):
    f = FakeFetcher({feeds.epss_url(date(2026, 12, 2)): epss_csv("2026-12-02", [("CVE-2026-0001", 0.1, 0.5)])})
    r = pipeline.refresh_epss(con, f, date(2026, 12, 4), days=1)
    assert r["newest"] == "2026-12-02"


def test_check_command_writes_summary(tmp_path):
    from kevradar.cli import main

    summary = tmp_path / "summary.md"
    rc = main(["--db", str(tmp_path / "k.db"), "--today", "2026-12-04", "check", "--summary", str(summary),
               "--strict"])
    assert rc == 1   # an empty database fails the volume and freshness checks
    assert "kev-radar data quality" in summary.read_text(encoding="utf-8")
