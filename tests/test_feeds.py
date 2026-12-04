from datetime import date

import pytest

from kevradar import feeds

from .conftest import epss_csv, kev_doc, kev_entry


def test_parse_kev_fields(kev_basic):
    assert kev_basic.version == "2026.12.01"
    log4j = kev_basic.entries[0]
    assert log4j.cve_id == "CVE-2021-44228"
    assert log4j.ransomware is True
    assert log4j.date_added == "2021-12-10"
    assert log4j.cwes == ["CWE-79"]
    assert kev_basic.entries[1].ransomware is False
    assert not kev_basic.missing_fields and not kev_basic.unknown_fields


def test_parse_kev_reports_drift():
    e = kev_entry("CVE-2026-0002", brandNewField=1)
    del e["notes"]
    cat = feeds.parse_kev(kev_doc([e]))
    assert cat.unknown_fields == {"brandNewField"}
    assert cat.missing_fields == {"notes"}


@pytest.mark.parametrize("raw", [b"not json", b'{"vulnerabilities": []}',
                                 kev_doc([kev_entry("CVE-BAD")]),
                                 b'{"count": 5, "vulnerabilities": [{"cveID": "CVE-2026-0001"}]}'])
def test_parse_kev_rejects_bad_input(raw):
    with pytest.raises(feeds.FeedError):
        feeds.parse_kev(raw)


def test_parse_epss_gzip_and_plain():
    rows = [("CVE-2021-44228", 0.97, 0.999), ("CVE-2026-0001", 0.01, 0.5)]
    for gz in (True, False):
        d = feeds.parse_epss(epss_csv("2026-12-03", rows, gz=gz), expected_day=date(2026, 12, 3))
        assert d.score_date == "2026-12-03"
        assert d.model_version == "v2026.06.15"
        assert d.rows == rows
        assert d.bad_rows == 0


def test_parse_epss_counts_bad_rows():
    raw = epss_csv("2026-12-03", [("CVE-2021-44228", 0.5, 0.9), ("CVE-x", 0.1, 0.1),
                                  ("CVE-2026-0001", 1.5, 0.1), ("CVE-2026-0002", "abc", 0.1)])
    d = feeds.parse_epss(raw)
    assert len(d.rows) == 1 and d.bad_rows == 3


def test_parse_epss_rejects_header_change_and_wrong_day():
    with pytest.raises(feeds.FeedError, match="header"):
        feeds.parse_epss(b"cve,score,pct\nCVE-2021-44228,0.1,0.1\n")
    with pytest.raises(feeds.FeedError, match="score_date"):
        feeds.parse_epss(epss_csv("2026-12-02", [("CVE-2021-44228", 0.1, 0.1)]), expected_day=date(2026, 12, 3))


def test_parse_nvd_page(nvd_page_bytes):
    page = feeds.parse_nvd_page(nvd_page_bytes)
    assert page.total == 2
    recs = {r.cve_id: r for r in page.records}
    log4j = recs["CVE-2021-44228"]
    assert log4j.cvss_score == 10.0
    assert log4j.cvss_version == "3.1"
    assert log4j.cvss_severity == "CRITICAL"
    assert log4j.has_kev is True
    assert log4j.cwe and log4j.cwe.startswith("CWE-")
    assert recs["CVE-2002-0367"].ssvc_exploitation == "active"


def test_pick_cvss_prefers_newest_version_and_primary():
    metrics = {
        "cvssMetricV2": [{"type": "Primary", "cvssData": {"version": "2.0", "baseScore": 4.0},
                          "baseSeverity": "MEDIUM"}],
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
            {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5, "baseSeverity": "HIGH"}},
        ],
    }
    rec = feeds.parse_nvd_cve({"id": "CVE-2026-0001", "metrics": metrics})
    assert (rec.cvss_version, rec.cvss_score, rec.cvss_severity) == ("3.1", 7.5, "HIGH")
    v2 = feeds.parse_nvd_cve({"id": "CVE-2026-0002", "metrics": {"cvssMetricV2": metrics["cvssMetricV2"]}})
    assert (v2.cvss_score, v2.cvss_severity) == (4.0, "MEDIUM")
    none = feeds.parse_nvd_cve({"id": "CVE-2026-0003"})
    assert none.cvss_score is None and none.has_kev is False


def test_nvd_windows_split_at_120_days():
    w = feeds.nvd_windows("2026-01-01T00:00:00.000Z", "2026-09-01T00:00:00.000Z")
    assert len(w) == 3
    assert w[0] == ("2026-01-01T00:00:00.000Z", "2026-05-01T00:00:00.000Z")
    assert w[-1][1] == "2026-09-01T00:00:00.000Z"
    assert feeds.nvd_windows("2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z") == []
