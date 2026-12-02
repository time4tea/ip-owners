"""Command line: build, check, lookup."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .build import all_sources, build
from .fetch import BuildStopped, Cache, fetch_source


def cmd_build(args):
    only = set(args.only.split(",")) if args.only else None
    try:
        build(Path(args.out), Path(args.cache), previous=args.previous,
              offline=args.offline, only=only)
    except BuildStopped as e:
        print(f"BUILD STOPPED: {e}", file=sys.stderr)
        return 1
    return 0


def cmd_check(args):
    """Fetch every source live (no cache fallback) and report."""
    import tempfile
    only = set(args.only.split(",")) if args.only else None
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        cache = Cache(Path(tmp))
        for s in all_sources():
            if only and s.id not in only:
                continue
            if s.static_file or (not s.urls and not s.fetch):
                continue
            try:
                r = fetch_source(s, cache)
                status = r.status
                detail = f"{r.count} entries"
                if r.status != "fresh":
                    failed += 1
                    detail = r.error or ""
            except BuildStopped as e:
                failed += 1
                status, detail = "FAILED", str(e).split(": ", 1)[-1]
            flag = "" if s.verified else "  (unverified)"
            print(f"{status:8} {s.id:32} {detail}{flag}")
    print(f"\n{failed} source(s) failed")
    return 1 if failed else 0


def cmd_lookup(args):
    import maxminddb
    with maxminddb.open_database(args.db) as db:
        for ip in args.ip:
            rec, prefix = db.get_with_prefix_len(ip)
            print(f"{ip} (/{prefix}): " + (json.dumps(rec, indent=2) if rec else "not found"))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ipowners")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="fetch sources and write the release files")
    b.add_argument("--out", default="dist")
    b.add_argument("--cache", default=".cache")
    b.add_argument("--previous", help="previous release's sources.json, for CHANGES.md")
    b.add_argument("--offline", action="store_true", help="use cached copies only")
    b.add_argument("--only", help="comma-separated source ids")
    b.set_defaults(fn=cmd_build)

    c = sub.add_parser("check", help="fetch every source live and report problems")
    c.add_argument("--only", help="comma-separated source ids")
    c.set_defaults(fn=cmd_check)

    l = sub.add_parser("lookup", help="look up addresses in a built database")
    l.add_argument("db")
    l.add_argument("ip", nargs="+")
    l.set_defaults(fn=cmd_lookup)

    args = ap.parse_args(argv)
    return args.fn(args)
