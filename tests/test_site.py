"""Keep the published pages honest: the methodology must quote the constants the code uses."""

import re
from pathlib import Path

from kevradar import db, score

SITE = Path(__file__).resolve().parent.parent / "site"


def test_methodology_quotes_the_weights():
    html = (SITE / "methodology.html").read_text(encoding="utf-8")
    rows = dict(re.findall(r"<tr><td>([^<]+)</td><td class=\"n num\">(\d+)</td>", html))
    assert rows == {"In CISA KEV": str(int(score.W_KEV)), "Known ransomware use": str(int(score.W_RANSOMWARE)),
                    "EPSS": str(int(score.W_EPSS)), "CVSS": str(int(score.W_CVSS)),
                    "Exploit recency": str(int(score.W_RECENCY)), "Vendor history": str(int(score.W_VENDOR))}


def test_methodology_quotes_the_thresholds():
    text = (SITE / "methodology.html").read_text(encoding="utf-8")
    assert f"Act now: {int(score.TIER_ACT_NOW)} or more" in text
    assert f"Next: {int(score.TIER_NEXT)} to {int(score.TIER_ACT_NOW)}" in text
    assert f"every {score.RECENCY_HALF_LIFE_DAYS} days" in text
    assert f"last {score.VENDOR_WINDOW_DAYS} days, full points at {score.VENDOR_SATURATION}" in text
    assert f"counts as {score.CVSS_MISSING_IMPUTE}" in text
    assert f"at least {db.JUMP_ABS:.2f}" in text and f"ended at {db.JUMP_FLOOR:.2f}" in text
    assert "can score 40 at most" in text
    assert f"changes by {db.SHIFT_COUNT_CHANGE:.0%} or more" in text
    assert f"at least {db.SHIFT_JUMP_MIN} jumps and at least {db.SHIFT_JUMP_FACTOR} times" in text
    assert int(score.W_EPSS + score.W_CVSS) == 40


def test_dashboard_tooltips_match_tiers():
    js = (SITE / "app.js").read_text(encoding="utf-8")
    assert f"Act now: score {int(score.TIER_ACT_NOW)}+" in js
    assert f"Next: {int(score.TIER_NEXT)} to {int(score.TIER_ACT_NOW)}" in js


def test_no_em_dashes_anywhere():
    root = SITE.parent
    for p in list(root.glob("kevradar/*.py")) + list(SITE.iterdir()) + list(root.glob("*.md")):
        assert chr(0x2014) not in p.read_text(encoding="utf-8"), p
