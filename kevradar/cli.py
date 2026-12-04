"""Command line: `python -m kevradar run` does everything; the other commands are its steps."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import date
from pathlib import Path

from . import db, export, pipeline, quality, score
from .net import Fetcher


def _today(args) -> date:
    return date.fromisoformat(args.today) if args.today else pipeline.utcnow().date()


def cmd_refresh(args, con) -> dict:
    fetcher = Fetcher(cache_dir=Path(args.cache) if args.cache else None)
    now = pipeline.utcnow()
    today = _today(args)
    started = pipeline.iso_z(now)
    run_id = con.execute("INSERT INTO runs(started_at) VALUES (?)", (started,)).lastrowid
    con.commit()
    info: dict = {"started": started}
    try:
        if "kev" in args.feeds:
            info["kev"] = {k: v for k, v in pipeline.refresh_kev(con, fetcher, today.isoformat()).items()
                           if k not in ("added", "removed", "changed")} | {
                "added": 0, "removed": 0}
        if "epss" in args.feeds:
            info["epss"] = pipeline.refresh_epss(con, fetcher, today, days=args.epss_days)
        if "nvd" in args.feeds:
            info["nvd"] = pipeline.refresh_nvd(con, fetcher, now, budget=args.nvd_budget)
        score.rescore(con, today)
        info["daily"] = pipeline.record_daily(con, today.isoformat())
        info["kev"] = {**info.get("kev", {}), "added": info["daily"]["kev_added"],
                       "removed": info["daily"]["kev_removed"]}
        info["requests"] = fetcher.requests_made
        info["finished"] = pipeline.iso_z(pipeline.utcnow())
        status = "ok"
    except Exception as e:
        info["error"] = f"{type(e).__name__}: {e}"
        status = "failed"
        raise
    finally:
        with con:
            con.execute("UPDATE runs SET finished_at = ?, status = ?, requests = ?, summary = ? WHERE id = ?",
                        (pipeline.iso_z(pipeline.utcnow()), status, fetcher.requests_made,
                         json.dumps(info), run_id))
    return info


def _last_run(con) -> dict:
    row = con.execute("SELECT summary FROM runs WHERE status = 'ok' ORDER BY id DESC LIMIT 1").fetchone()
    return json.loads(row[0]) if row and row[0] else {}


def cmd_check(args, con) -> int:
    checks = quality.run_checks(con, _today(args))
    md = quality.to_markdown(checks, header={"EPSS date": db.get_state(con, "epss_date"),
                                             "KEV version": db.get_state(con, "kev_version")})
    md += "\n" + quality.changes_markdown(con, _today(args))
    target = args.summary or os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as f:
            f.write(md)
    print(md)
    return 1 if args.strict and not quality.summarize(checks)["ok"] else 0


def cmd_export(args, con) -> dict:
    checks = quality.run_checks(con, _today(args))
    res = export.export_site(con, Path(args.out), _today(args), checks, _last_run(con))
    print(json.dumps(res, indent=2))
    return res


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="kevradar", description=__doc__)
    p.add_argument("--db", default="data/kevradar.db", help="SQLite file (default: data/kevradar.db)")
    p.add_argument("--today", help="override the run date (YYYY-MM-DD), for tests and replays")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_refresh_args(sp):
        sp.add_argument("--cache", default="cache", help="HTTP cache folder ('' to disable)")
        sp.add_argument("--feeds", nargs="+", default=["kev", "epss", "nvd"], choices=["kev", "epss", "nvd"])
        sp.add_argument("--epss-days", type=int, default=2, help="EPSS days to load if missing (backfill)")
        sp.add_argument("--nvd-budget", type=int, default=40, help="max single-CVE NVD lookups per run")

    add_refresh_args(sub.add_parser("refresh", help="fetch feeds, load, score"))
    sub.add_parser("score", help="recompute priority scores from what is loaded")
    c = sub.add_parser("check", help="data-quality checks, appended to the run summary")
    c.add_argument("--summary", help="Markdown file to append to (default: $GITHUB_STEP_SUMMARY)")
    c.add_argument("--strict", action="store_true", help="exit 1 if any check fails")
    e = sub.add_parser("export", help="write the static site")
    e.add_argument("--out", default="public")
    r = sub.add_parser("run", help="refresh + check + export")
    add_refresh_args(r)
    r.add_argument("--out", default="public")
    r.add_argument("--summary")
    r.add_argument("--strict", action="store_true")

    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", stream=sys.stderr)
    con = db.connect(args.db)
    try:
        if args.cmd == "refresh":
            print(json.dumps(cmd_refresh(args, con), indent=2))
        elif args.cmd == "score":
            print(f"scored {len(score.rescore(con, _today(args)))} CVEs")
        elif args.cmd == "check":
            return cmd_check(args, con)
        elif args.cmd == "export":
            cmd_export(args, con)
        elif args.cmd == "run":
            cmd_refresh(args, con)
            rc = cmd_check(args, con)
            cmd_export(args, con)
            return rc
    finally:
        con.close()
    return 0
