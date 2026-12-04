import gzip
import json
from pathlib import Path

import pytest

from kevradar import db, feeds

FIX = Path(__file__).parent / "fixtures"


def kev_doc(entries, version="2026.12.01"):
    return json.dumps({"title": "test", "catalogVersion": version, "dateReleased": "2026-12-01T00:00:00Z",
                       "count": len(entries), "vulnerabilities": entries}).encode()


def kev_entry(cve, vendor="Acme", product="Widget", added="2026-11-01", ransomware="Unknown", **extra):
    e = {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": f"{vendor} {product} bug",
         "dateAdded": added, "shortDescription": "desc", "requiredAction": "patch", "dueDate": "2026-11-22",
         "knownRansomwareCampaignUse": ransomware, "notes": "", "cwes": ["CWE-79"]}
    e.update(extra)
    return e


def epss_csv(day, rows, model="v2026.06.15", gz=True):
    text = f"#model_version:{model},score_date:{day}T12:00:00Z\ncve,epss,percentile\n"
    text += "".join(f"{c},{e},{p}\n" for c, e, p in rows)
    return gzip.compress(text.encode()) if gz else text.encode()


class FakeFetcher:
    """Serves canned bodies by URL; raises FetchError for anything unknown, like a 404 would."""

    def __init__(self, routes):
        self.routes = routes
        self.calls = []
        self.requests_made = 0

    def get(self, url, **kw):
        from kevradar.net import FetchError, Response

        self.calls.append(url)
        self.requests_made += 1
        for key, body in self.routes.items():
            if key == url or (key.endswith("*") and url.startswith(key[:-1])):
                return Response(200, body() if callable(body) else body, {})
        raise FetchError(f"HTTP 404 for {url}")


@pytest.fixture
def con():
    c = db.connect(":memory:")
    yield c
    c.close()


@pytest.fixture
def nvd_page_bytes():
    return (FIX / "nvd_page.json").read_bytes()


@pytest.fixture
def kev_basic():
    return feeds.parse_kev(kev_doc([
        kev_entry("CVE-2021-44228", vendor="Apache", product="Log4j2", added="2021-12-10", ransomware="Known"),
        kev_entry("CVE-2002-0367", vendor="Microsoft", product="Windows", added="2022-03-03"),
        kev_entry("CVE-2026-0001", vendor="Acme", added="2026-11-28"),
    ]))
