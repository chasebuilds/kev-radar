"""Parsers for the public feeds. Pure functions: bytes in, typed rows out, so they test without a network."""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
from dataclasses import dataclass, field
from datetime import date, timedelta

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-{day}.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")

KEV_FIELDS = {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
              "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes"}


class FeedError(ValueError):
    """The feed did not look like what we expect. Raised instead of loading bad data."""


@dataclass
class KevEntry:
    cve_id: str
    vendor: str
    product: str
    name: str
    date_added: str
    due_date: str | None
    ransomware: bool
    short_description: str
    cwes: list[str] = field(default_factory=list)


@dataclass
class KevCatalog:
    version: str
    released: str
    entries: list[KevEntry]
    unknown_fields: set[str]
    missing_fields: set[str]


def _iso_date(value: str | None) -> str | None:
    if not value:
        return None
    return date.fromisoformat(value[:10]).isoformat()


def parse_kev(raw: bytes) -> KevCatalog:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise FeedError(f"KEV is not JSON: {e}") from e
    vulns = doc.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        raise FeedError("KEV has no vulnerabilities list")
    if isinstance(doc.get("count"), int) and doc["count"] != len(vulns):
        raise FeedError(f"KEV count field says {doc['count']} but list has {len(vulns)}")
    seen_fields: set[str] = set()
    entries: list[KevEntry] = []
    for v in vulns:
        seen_fields.update(v.keys())
        cve = (v.get("cveID") or "").strip()
        if not CVE_RE.match(cve):
            raise FeedError(f"KEV entry with bad CVE id: {cve!r}")
        entries.append(KevEntry(
            cve_id=cve,
            vendor=(v.get("vendorProject") or "").strip(),
            product=(v.get("product") or "").strip(),
            name=(v.get("vulnerabilityName") or "").strip(),
            date_added=_iso_date(v.get("dateAdded")) or "",
            due_date=_iso_date(v.get("dueDate")),
            ransomware=(v.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
            short_description=(v.get("shortDescription") or "").strip(),
            cwes=[c for c in (v.get("cwes") or []) if isinstance(c, str)],
        ))
    return KevCatalog(
        version=str(doc.get("catalogVersion", "")),
        released=str(doc.get("dateReleased", "")),
        entries=entries,
        unknown_fields=seen_fields - KEV_FIELDS - {"cwes", "forensicTriage"},
        missing_fields=KEV_FIELDS - seen_fields,
    )


@dataclass
class EpssDay:
    score_date: str
    model_version: str
    rows: list[tuple[str, float, float]]  # (cve, epss, percentile)
    bad_rows: int


def epss_url(day: date) -> str:
    return EPSS_URL.format(day=day.isoformat())


def parse_epss(raw: bytes, expected_day: date | None = None) -> EpssDay:
    """Parse one EPSS daily file (gzip or plain CSV). The first line is a #model_version comment."""
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    text = io.StringIO(raw.decode("utf-8"))
    first = text.readline().strip()
    meta = {}
    if first.startswith("#"):
        for part in first.lstrip("#").split(","):
            if ":" in part:
                k, v = part.split(":", 1)
                meta[k.strip()] = v.strip()
    else:
        text.seek(0)
    reader = csv.reader(text)
    header = next(reader, None)
    if header != ["cve", "epss", "percentile"]:
        raise FeedError(f"EPSS header changed: {header}")
    rows: list[tuple[str, float, float]] = []
    bad = 0
    for rec in reader:
        try:
            cve, e, p = rec[0], float(rec[1]), float(rec[2])
        except (IndexError, ValueError):
            bad += 1
            continue
        if not CVE_RE.match(cve) or not (0.0 <= e <= 1.0) or not (0.0 <= p <= 1.0):
            bad += 1
            continue
        rows.append((cve, e, p))
    score_date = meta.get("score_date", "")[:10] or (expected_day.isoformat() if expected_day else "")
    if not score_date:
        raise FeedError("EPSS file has no score date")
    if expected_day and score_date != expected_day.isoformat():
        raise FeedError(f"EPSS file for {expected_day} says score_date {score_date}")
    if not rows:
        raise FeedError("EPSS file has no rows")
    return EpssDay(score_date=score_date, model_version=meta.get("model_version", ""), rows=rows, bad_rows=bad)


@dataclass
class NvdRecord:
    cve_id: str
    published: str | None
    last_modified: str | None
    vuln_status: str | None
    cvss_version: str | None
    cvss_score: float | None
    cvss_severity: str | None
    cvss_vector: str | None
    cwe: str | None
    has_kev: bool
    ssvc_exploitation: str | None
    ssvc_automatable: str | None
    ssvc_technical_impact: str | None


# Prefer the newest CVSS version NVD has, and NVD's own (Primary) score over a CNA's (Secondary).
CVSS_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def _pick_cvss(metrics: dict) -> tuple[str | None, float | None, str | None, str | None]:
    for key in CVSS_KEYS:
        items = metrics.get(key) or []
        if not items:
            continue
        items = sorted(items, key=lambda m: 0 if m.get("type") == "Primary" else 1)
        m = items[0]
        data = m.get("cvssData") or {}
        score = data.get("baseScore")
        if score is None:
            continue
        sev = data.get("baseSeverity") or m.get("baseSeverity")
        return str(data.get("version") or key[-2:]), float(score), sev, data.get("vectorString")
    return None, None, None, None


def _pick_ssvc(metrics: dict) -> tuple[str | None, str | None, str | None]:
    for item in metrics.get("ssvcV203") or []:
        opts = {}
        for o in (item.get("ssvcData") or {}).get("options") or []:
            opts.update(o)
        if opts:
            return opts.get("exploitation"), opts.get("automatable"), opts.get("technicalImpact")
    return None, None, None


def parse_nvd_cve(cve: dict) -> NvdRecord:
    metrics = cve.get("metrics") or {}
    ver, score, sev, vec = _pick_cvss(metrics)
    expl, auto, impact = _pick_ssvc(metrics)
    cwe = None
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            val = d.get("value", "")
            if val.startswith("CWE-"):
                cwe = val
                break
        if cwe:
            break
    return NvdRecord(
        cve_id=cve["id"], published=cve.get("published"), last_modified=cve.get("lastModified"),
        vuln_status=cve.get("vulnStatus"), cvss_version=ver, cvss_score=score, cvss_severity=sev,
        cvss_vector=vec, cwe=cwe, has_kev=bool(cve.get("cisaExploitAdd")),
        ssvc_exploitation=expl, ssvc_automatable=auto, ssvc_technical_impact=impact,
    )


@dataclass
class NvdPage:
    total: int
    start_index: int
    per_page: int
    records: list[NvdRecord]


def parse_nvd_page(raw: bytes) -> NvdPage:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as e:
        raise FeedError(f"NVD page is not JSON: {e}") from e
    for key in ("totalResults", "startIndex", "resultsPerPage", "vulnerabilities"):
        if key not in doc:
            raise FeedError(f"NVD page missing {key}")
    recs = [parse_nvd_cve(v["cve"]) for v in doc["vulnerabilities"] if "cve" in v]
    return NvdPage(doc["totalResults"], doc["startIndex"], doc["resultsPerPage"], recs)


def nvd_windows(start: str, end: str, max_days: int = 120) -> list[tuple[str, str]]:
    """Split [start, end) into windows NVD accepts (lastMod ranges are capped at 120 days)."""
    from datetime import datetime

    s = datetime.fromisoformat(start.replace("Z", "+00:00"))
    e = datetime.fromisoformat(end.replace("Z", "+00:00"))
    out = []
    while s < e:
        nxt = min(e, s + timedelta(days=max_days))
        out.append((s.strftime("%Y-%m-%dT%H:%M:%S.000Z"), nxt.strftime("%Y-%m-%dT%H:%M:%S.000Z")))
        s = nxt
    return out
