import sqlite3

import pytest

from kevradar import db, feeds

from .conftest import epss_csv, kev_doc, kev_entry


def counts(con):
    return {t: con.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in db.EXPECTED_TABLES}


def test_schema_created_and_versioned(con):
    assert con.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert set(db.EXPECTED_TABLES) <= names


def test_migrate_refuses_newer_schema(con):
    con.execute(f"PRAGMA user_version = {db.SCHEMA_VERSION + 1}")
    with pytest.raises(RuntimeError):
        db.migrate(con)


def test_constraints_reject_bad_rows(con):
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO epss_current VALUES ('CVE-2026-0001', 1.5, 0.1)")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("INSERT INTO kev(cve_id, vendor, product, name, date_added, ransomware, short_description, "
                    "first_seen, last_seen) VALUES ('NOT-A-CVE', 'a', 'b', 'c', '2026-01-01', 0, 'd', 'x', 'x')")


def test_kev_load_is_idempotent_and_first_load_has_no_events(con, kev_basic):
    r1 = db.load_kev(con, kev_basic, "2026-12-01")
    snap = counts(con)
    r2 = db.load_kev(con, kev_basic, "2026-12-01")
    assert counts(con) == snap
    assert r1["first_load"] and r1["added"] == []
    assert r2["added"] == [] and r2["removed"] == [] and r2["changed"] == []
    assert snap["kev_events"] == 0


def test_kev_day_over_day_events(con, kev_basic):
    db.load_kev(con, kev_basic, "2026-12-01")
    nxt = feeds.parse_kev(kev_doc([
        kev_entry("CVE-2021-44228", vendor="Apache", product="Log4j2", added="2021-12-10", ransomware="Known"),
        kev_entry("CVE-2026-0001", vendor="Acme", added="2026-11-28", ransomware="Known"),  # changed
        kev_entry("CVE-2026-0009", vendor="Acme", added="2026-12-02"),                    # added
    ]))  # CVE-2002-0367 removed
    r = db.load_kev(con, nxt, "2026-12-02")
    assert r["added"] == ["CVE-2026-0009"]
    assert r["removed"] == ["CVE-2002-0367"]
    assert r["changed"] == ["CVE-2026-0001"]
    ev = sorted(tuple(x) for x in con.execute("SELECT cve_id, event FROM kev_events"))
    assert ev == [("CVE-2002-0367", "removed"), ("CVE-2026-0001", "changed"), ("CVE-2026-0009", "added")]
    assert con.execute("SELECT removed_on FROM kev WHERE cve_id='CVE-2002-0367'").fetchone()[0] == "2026-12-02"
    # It comes back: counted as added again, removal cleared.
    r3 = db.load_kev(con, feeds.parse_kev(kev_doc([kev_entry("CVE-2002-0367")])), "2026-12-03")
    assert "CVE-2002-0367" in r3["added"]
    assert con.execute("SELECT removed_on FROM kev WHERE cve_id='CVE-2002-0367'").fetchone()[0] is None


@pytest.mark.parametrize("prev,cur,expected", [
    (0.01, 0.12, True),    # +11 points
    (0.03, 0.07, True),    # more than doubled and above the 5 percent floor
    (0.01, 0.03, False),   # tripled but still below the floor
    (0.40, 0.45, False),   # small move
    (0.50, 0.40, False),   # drop
    (0.0, 0.06, False),    # from zero: ratio undefined, +6 points is below the absolute bar
])
def test_is_jump(prev, cur, expected):
    assert db.is_jump(prev, cur) is expected


def test_epss_load_detects_jumps_and_is_idempotent(con, kev_basic):
    db.load_kev(con, kev_basic, "2026-12-01")
    d1 = feeds.parse_epss(epss_csv("2026-12-01", [("CVE-2021-44228", 0.90, 0.99), ("CVE-2026-0001", 0.01, 0.3),
                                                  ("CVE-2026-0050", 0.02, 0.4)]))
    d2 = feeds.parse_epss(epss_csv("2026-12-02", [("CVE-2021-44228", 0.91, 0.99), ("CVE-2026-0001", 0.30, 0.95),
                                                  ("CVE-2026-0050", 0.06, 0.7)]))
    assert db.load_epss(con, d1, "t")["jumps"] == 0
    r = db.load_epss(con, d2, "t")
    assert r["jumps"] == 2 and r["became_current"]
    jumped = {x[0] for x in con.execute("SELECT cve_id FROM epss_jumps")}
    assert jumped == {"CVE-2026-0001", "CVE-2026-0050"}
    assert db.get_state(con, "epss_date") == "2026-12-02"
    assert con.execute("SELECT epss FROM epss_current WHERE cve_id='CVE-2026-0001'").fetchone()[0] == 0.30
    snap = counts(con)
    assert db.load_epss(con, d2, "t")["skipped"] is True
    assert counts(con) == snap
    # history kept only for tracked CVEs: KEV entries plus the jumper that is not in KEV
    hist = {x[0] for x in con.execute("SELECT cve_id FROM epss_history WHERE score_date='2026-12-02'")}
    assert hist == {"CVE-2021-44228", "CVE-2026-0001", "CVE-2026-0050"}
    day = con.execute("SELECT * FROM epss_days WHERE score_date='2026-12-02'").fetchone()
    assert day["rows"] == 3 and day["n_ge_10"] == 2 and day["n_ge_50"] == 1


def test_older_epss_day_never_replaces_current(con):
    db.load_epss(con, feeds.parse_epss(epss_csv("2026-12-02", [("CVE-2026-0001", 0.5, 0.9)])), "t")
    r = db.load_epss(con, feeds.parse_epss(epss_csv("2026-12-01", [("CVE-2026-0001", 0.1, 0.5)])), "t")
    assert r["became_current"] is False
    assert db.get_state(con, "epss_date") == "2026-12-02"
    assert con.execute("SELECT epss FROM epss_current").fetchone()[0] == 0.5


def test_nvd_upsert_keeps_newer_record(con, nvd_page_bytes):
    recs = feeds.parse_nvd_page(nvd_page_bytes).records
    assert db.upsert_nvd(con, recs, "t1") == 2
    db.upsert_nvd(con, recs, "t1")
    assert con.execute("SELECT COUNT(*) FROM nvd").fetchone()[0] == 2
    old = feeds.NvdRecord("CVE-2021-44228", None, "2000-01-01T00:00:00", None, "2.0", 1.0, "LOW", None, None,
                          False, None, None, None)
    db.upsert_nvd(con, [old], "t2")
    assert con.execute("SELECT cvss_score FROM nvd WHERE cve_id='CVE-2021-44228'").fetchone()[0] == 10.0
