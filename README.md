# kev-radar

[![ci](https://github.com/chasebuilds/kev-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/chasebuilds/kev-radar/actions/workflows/ci.yml)
[![refresh](https://github.com/chasebuilds/kev-radar/actions/workflows/refresh.yml/badge.svg)](https://github.com/chasebuilds/kev-radar/actions/workflows/refresh.yml)

A small data pipeline that answers one question every day: **of the vulnerabilities known or likely to be exploited, which should be patched first?**

It pulls three public, keyless feeds (CISA KEV, FIRST EPSS, NVD CVE API 2.0), loads them into SQLite with incremental, idempotent loads, scores each CVE with a documented formula, tracks what changed since yesterday, checks its own data quality, and publishes a static dashboard.

**Live dashboard:** https://chasebuilds.github.io/kev-radar/ (refreshed daily by GitHub Actions)
**Methodology and limits:** https://chasebuilds.github.io/kev-radar/methodology.html

![Dashboard overview](docs/screenshot-overview.png)

## Pipeline

```mermaid
flowchart LR
  subgraph feeds [Public feeds, read only]
    KEV[CISA KEV JSON<br/>conditional GET]
    EPSS[FIRST EPSS daily CSV<br/>dated files, cached]
    NVD[NVD CVE API 2.0<br/>no key, 6.5 s spacing,<br/>incremental by lastModified]
  end
  KEV --> P[parse + validate<br/>feeds.py]
  EPSS --> P
  NVD --> P
  P --> DB[(SQLite<br/>kev, epss_current, epss_history,<br/>nvd, events, jumps)]
  DB --> S[priority score<br/>score.py]
  DB --> C[day-over-day changes<br/>KEV added/removed, EPSS jumps]
  S --> Q[data-quality checks<br/>schema, null rates, drift]
  C --> Q
  Q --> X[export JSON + static site]
  Q --> R[GitHub Actions run summary]
  X --> GP[GitHub Pages]
```

| Step | What happens | Where |
|---|---|---|
| Fetch | One User-Agent naming the project, exponential backoff with jitter, `Retry-After`, ETag / If-Modified-Since, host allow list | `kevradar/net.py` |
| Parse | Strict parsers that raise on a changed header, bad CVE id or count mismatch, and report added or missing KEV fields | `kevradar/feeds.py` |
| Load | `CHECK` constraints, upserts, `PRAGMA user_version` migrations; running a load twice changes nothing | `kevradar/db.py` |
| NVD sync | First run: every KEV CVE in one `hasKev` query. After that: only CVEs NVD modified since the last cursor (1 hour overlap, 120-day windows), plus up to 40 single lookups for ranked CVEs still missing CVSS | `kevradar/pipeline.py` |
| Score | KEV 35, ransomware 5, EPSS 25, CVSS 15, exploit recency 10, vendor history 10 | `kevradar/score.py` |
| Changes | New / removed / changed KEV entries per run, EPSS jumps between consecutive days | `kevradar/db.py` |
| Quality | Schema, row counts, duplicates, null rates, cross-feed coverage, freshness, field drift, row-count drift, model-version change, jump-volume spikes | `kevradar/quality.py` |
| Publish | Compact JSON plus a no-build static site | `kevradar/export.py`, `site/` |

## The score in one line

`score = 35*in_kev + 5*ransomware + 25*(0.5*epss_percentile + 0.5*epss) + 15*cvss/10 + 10*recency + 10*vendor`

Recency halves every 180 days since the KEV `dateAdded`. Vendor history grows with the log of the vendor's KEV entries in the last two years. A CVE outside KEV tops out at 40, so it never outranks a KEV entry. Tiers: act now at 85+, next at 70+, watch below. The [methodology page](site/methodology.html) explains each choice and what the number does **not** mean, and `tests/test_site.py` fails if that page drifts from the constants in the code.

## Run it

Python 3.12+ and the standard library only. `pytest` and `ruff` are for development.

```bash
python -m kevradar run --epss-days 2 --out public      # fetch, load, score, check, export
python -m http.server -d public 8000                   # view the dashboard
```

Other commands: `refresh`, `score`, `check --strict --summary out.md`, `export --out DIR`. The database lives at `data/kevradar.db`; HTTP responses are cached under `cache/`. A first run takes a few minutes, most of it the NVD download and its rate limit.

```bash
python -m pip install pytest ruff
python -m ruff check .
python -m pytest -q
```

The tests run offline against canned feeds: parsers, idempotent loads, KEV add / remove / change events, EPSS jump rules, score bounds, retry and caching behavior, a two-day end-to-end run, and the export.

## Automation

- `ci.yml`: lint and tests on Ubuntu and Windows, Python 3.12 and 3.14.
- `refresh.yml`: daily at 14:30 UTC (after EPSS publishes). Restores the SQLite file from the Actions cache, runs the pipeline with `--strict`, writes the quality table to the run summary, saves the database, and deploys to Pages. If any quality check fails, nothing is deployed and the previous site stays up. With no cached database it cold-starts with a 30-day EPSS backfill.

## Limits

- **No knowledge of your environment.** The score ranks public evidence; it does not know what you run or what is exposed. Filter to your vendors first.
- **Weights are judgment, not a fitted model.** There is no ground-truth label for "should have been patched first", so nothing here is validated against outcomes.
- **CVSS coverage outside KEV is partial.** NVD's keyless limit is 5 requests per 30 seconds, and the pipeline spends at most 40 single lookups per run to keep the daily job short, so filling in all ~3,000 non-KEV CVEs takes weeks. Missing CVSS counts as 5.0 and is flagged. The Quality view shows current coverage.
- **History depends on the cache.** Day-over-day tables live in the SQLite file kept in the Actions cache. If that cache is evicted, KEV history rebuilds from `dateAdded`, but past EPSS jumps older than the 30-day backfill and past KEV removal events are lost.
- **EPSS history is kept only for tracked CVEs** (KEV entries and anything that jumped), to keep the database around 30 MB.
- **KEV is not complete.** It lists bugs CISA has evidence for and a remediation for. Absence from KEV is not evidence of safety.

## Data sources and attribution

- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [FIRST Exploit Prediction Scoring System (EPSS)](https://www.first.org/epss/)
- [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities). This product uses the NVD API but is not endorsed or certified by the NVD.

The pipeline only downloads public files from those three hosts. It does not scan, probe or contact any other system.

## License

MIT
