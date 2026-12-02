"""Fetch every source, resolve overlaps and write the release files."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Optional

from netaddr import IPSet
from mmdb_writer import MMDBWriter

from .fetch import BuildStopped, Cache, Result, fetch_source, http_get
from .merge import resolve
from .model import CATEGORIES, Source
from .sources import feeds
from .static import STALE_WARN_DAYS, bogon_source, load_static, static_age_days

DATABASE_TYPE = "IP-Owners"
MMDB_NAME = "ip-owners.mmdb"


def all_sources() -> list[Source]:
    return [bogon_source()] + feeds() + load_static()


def collect(sources, cache: Cache, getter=http_get, offline=False, now=None, log=print):
    results = []
    for s in sources:
        if s.static_file:
            r = fetch_source(s, cache, now=now, getter=getter, offline=False)
            r.status = "static"
            age = static_age_days(s)
            if age > STALE_WARN_DAYS:
                r.warnings.append(f"last verified {age} days ago ({s.static_file})")
        elif not s.urls and not s.fetch:  # generated
            r = fetch_source(s, cache, now=now, getter=getter)
            r.status = "generated"
        else:
            r = fetch_source(s, cache, now=now, getter=getter, offline=offline)
        for w in r.warnings:
            log(f"WARN {s.id}: {w}")
        log(f"{r.status:9} {r.count:7} {s.id}")
        results.append(r)
    return results


def _description(results, built: dt.datetime) -> str:
    status = Counter(r.status for r in results)
    used = sum(1 for r in results if r.status != "skipped")
    extra = ", ".join(f"{n} {k}" for k, n in sorted(status.items()) if k in ("stale", "skipped"))
    return (
        f"IP owners database, built {built:%Y-%m-%d} from {used} sources"
        + (f" ({extra})" if extra else "")
        + ". Each record's `source` field names the list it came from and its terms; "
        "see SOURCES.md. Data remains subject to each source's own terms."
    )


def write_mmdb(path: Path, resolved, description: str):
    writer = MMDBWriter(
        ip_version=6,
        ipv4_compatible=True,
        database_type=DATABASE_TYPE,
        languages=["en"],
        description={"en": description},
    )
    groups = defaultdict(list)
    recs = {}
    for net, rec in resolved:
        key = id(rec)
        recs[key] = rec
        groups[key].append(str(net))
    for key, nets in groups.items():
        writer.insert_network(IPSet(nets), recs[key])
    tmp = path.with_suffix(".tmp")
    writer.to_db_file(str(tmp))
    tmp.replace(path)


def sources_manifest(results, built) -> dict:
    out = []
    for r in results:
        s = r.source
        cats = Counter(e.category for e in r.entries)
        out.append({
            "id": s.id,
            "name": s.name,
            "owner": s.owner,
            "category": s.category,
            "categories": dict(sorted(cats.items())),
            "trust": s.trust,
            "license": s.license,
            "homepage": s.homepage,
            "urls": s.urls,
            "static_file": s.static_file,
            "last_verified": s.last_verified,
            "policy": {"max_stale_days": s.max_stale_days, "then": s.then},
            "weak": s.weak,
            "status": r.status,
            "entries": r.count,
            "fetched_at": (dt.datetime.fromtimestamp(r.fetched_at, dt.timezone.utc).isoformat()
                           if r.fetched_at else None),
            "error": r.error,
            "warnings": r.warnings,
            "notes": s.notes,
        })
    return {"built": built.isoformat(), "database_type": DATABASE_TYPE, "sources": out}


def sources_md(manifest) -> str:
    lines = [
        "# Sources",
        "",
        f"Built {manifest['built']}.",
        "",
        "Every range in the database carries a `source` record naming the list it came",
        "from. The data remains subject to each source's own terms, listed below.",
        "",
        "| Source | Category | Trust | Status | Entries | Terms |",
        "|---|---|---|---|---:|---|",
    ]
    for s in manifest["sources"]:
        name = f"[{s['name']}]({s['homepage'] or (s['urls'][0] if s['urls'] else '')})"
        lines.append(
            f"| {name} | {s['category']} | {s['trust']} | {s['status']} | "
            f"{s['entries']} | {s['license']} |"
        )
    return "\n".join(lines) + "\n"


def changes_md(manifest, previous: Optional[dict], range_counts: Counter) -> str:
    lines = [f"# Changes in {manifest['built'][:10]}", ""]
    prev = {s["id"]: s for s in (previous or {}).get("sources", [])}
    rows = []
    for s in manifest["sources"]:
        p = prev.get(s["id"])
        before = p["entries"] if p else None
        delta = "new" if before is None else f"{s['entries'] - before:+d}"
        if before is None or s["entries"] != before or (p and p["status"] != s["status"]):
            rows.append(f"| {s['id']} | {before if before is not None else ''} | "
                        f"{s['entries']} | {delta} | {s['status']} |")
    removed = sorted(set(prev) - {s["id"] for s in manifest["sources"]})
    if rows:
        lines += ["| Source | Before | After | Change | Status |", "|---|---:|---:|---:|---|", *rows, ""]
    else:
        lines += ["No changes in source entry counts.", ""]
    if removed:
        lines += ["Removed sources: " + ", ".join(removed), ""]
    problems = [s for s in manifest["sources"] if s["status"] in ("stale", "skipped") or s["warnings"]]
    if problems:
        lines += ["## Warnings", ""]
        for s in problems:
            for w in s["warnings"] or [s["status"]]:
                lines.append(f"- `{s['id']}`: {w}")
        lines.append("")
    lines += ["## Resolved ranges by category", "", "| Category | Ranges |", "|---|---:|"]
    for c in CATEGORIES:
        if range_counts.get(c):
            lines.append(f"| {c} | {range_counts[c]} |")
    return "\n".join(lines) + "\n"


def build(out_dir: Path, cache_dir: Path, previous: Optional[Path] = None,
          getter=http_get, offline=False, only: Optional[set] = None,
          sources: Optional[list] = None, log=print, now=None) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    built = dt.datetime.fromtimestamp(now or time.time(), dt.timezone.utc).replace(microsecond=0)
    sources = sources if sources is not None else all_sources()
    if only:
        sources = [s for s in sources if s.id in only]

    results = collect(sources, Cache(cache_dir), getter=getter, offline=offline, now=now, log=log)

    items = [(e, r.source) for r in results for e in r.entries]
    resolved = resolve(items)
    range_counts = Counter(rec["category"] for _, rec in resolved)

    write_mmdb(out_dir / MMDB_NAME, resolved, _description(results, built))
    manifest = sources_manifest(results, built)
    (out_dir / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (out_dir / "SOURCES.md").write_text(sources_md(manifest))
    prev = json.loads(Path(previous).read_text()) if previous and Path(previous).exists() else None
    (out_dir / "CHANGES.md").write_text(changes_md(manifest, prev, range_counts))

    sums = []
    for name in (MMDB_NAME, "sources.json", "SOURCES.md", "CHANGES.md"):
        h = hashlib.sha256((out_dir / name).read_bytes()).hexdigest()
        sums.append(f"{h}  {name}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    log(f"wrote {out_dir / MMDB_NAME}: {len(resolved)} ranges from {len(items)} entries")
    return manifest


__all__ = ["build", "all_sources", "BuildStopped"]
