import itertools
from datetime import date

import pytest

from kevradar import score
from kevradar.score import Inputs, score_one

TODAY = date(2026, 12, 4)


def test_weights_sum_to_100():
    assert sum(score.WEIGHTS.values()) == 100


def test_maximum_possible_score_is_100():
    s = score_one(Inputs("CVE-2026-0001", in_kev=True, ransomware=True, epss=1.0, epss_pct=1.0, cvss=10.0,
                         date_added=TODAY.isoformat(), vendor_recent_kev=score.VENDOR_SATURATION), TODAY)
    assert s.score == 100 and s.tier == "act-now" and s.flags == []


def test_non_kev_cannot_pass_40():
    s = score_one(Inputs("CVE-2026-0002", epss=1.0, epss_pct=1.0, cvss=10.0), TODAY)
    assert s.score == 40 and s.tier == "watch"
    assert s.components["recency"] == 0 and s.components["vendor"] == 0


def test_missing_cvss_is_imputed_and_flagged():
    s = score_one(Inputs("CVE-2026-0003", in_kev=True, epss=0.5, epss_pct=0.9), TODAY)
    assert "cvss-missing" in s.flags
    assert s.components["cvss"] == pytest.approx(score.W_CVSS * score.CVSS_MISSING_IMPUTE / 10)


def test_missing_epss_flagged_and_zero():
    s = score_one(Inputs("CVE-2026-0004", in_kev=True, cvss=7.0), TODAY)
    assert "epss-missing" in s.flags and s.components["epss"] == 0


def test_recency_half_life():
    assert score.recency_factor(TODAY.isoformat(), TODAY) == 1.0
    half = date.fromordinal(TODAY.toordinal() - score.RECENCY_HALF_LIFE_DAYS).isoformat()
    assert score.recency_factor(half, TODAY) == pytest.approx(0.5)
    assert score.recency_factor(None, TODAY) == 0.0
    future = "2027-01-01"   # clock skew: treated as today, not more than full points
    assert score.recency_factor(future, TODAY) == 1.0


def test_vendor_factor_monotonic_and_capped():
    vals = [score.vendor_factor(n) for n in range(0, 60)]
    assert vals[0] == 0
    assert all(a <= b for a, b in itertools.pairwise(vals))
    assert vals[score.VENDOR_SATURATION] == pytest.approx(1.0)
    assert max(vals) == 1.0


def test_tiers():
    assert score.tier_for(score.TIER_ACT_NOW) == "act-now"
    assert score.tier_for(score.TIER_ACT_NOW - 0.01) == "next"
    assert score.tier_for(score.TIER_NEXT) == "next"
    assert score.tier_for(0) == "watch"


def test_score_is_sum_of_components():
    s = score_one(Inputs("CVE-2026-0005", in_kev=True, epss=0.3, epss_pct=0.97, cvss=8.8, date_added="2026-06-01",
                         vendor_recent_kev=7), TODAY)
    assert s.score == pytest.approx(sum(s.components.values()), abs=0.05)
    assert 0 <= s.score <= 100


def test_rescore_universe(con, kev_basic):
    from kevradar import db, feeds

    from .conftest import epss_csv

    db.load_kev(con, kev_basic, TODAY.isoformat())
    db.load_epss(con, feeds.parse_epss(epss_csv("2026-12-04", [
        ("CVE-2021-44228", 0.97, 0.999), ("CVE-2026-0100", 0.6, 0.995), ("CVE-2026-0200", 0.001, 0.1)])), "t")
    scored = {s.cve_id: s for s in score.rescore(con, TODAY)}
    # 3 KEV + the high-percentile non-KEV; the low one is outside the universe
    assert set(scored) == {"CVE-2021-44228", "CVE-2002-0367", "CVE-2026-0001", "CVE-2026-0100"}
    assert scored["CVE-2021-44228"].score > scored["CVE-2026-0100"].score
    assert con.execute("SELECT COUNT(*) FROM priority").fetchone()[0] == 4
    score.rescore(con, TODAY)
    assert con.execute("SELECT COUNT(*) FROM priority").fetchone()[0] == 4
