"""Fetching with a per-source failure policy and a cache of last good copies.

For each source:
  1. Download every URL (or run the source's custom fetch).
  2. Parse and sanity-check (min_entries, max_shrink vs the last good copy,
     optional upstream freshness).
  3. If all good: save as the new last good copy -> status "fresh".
  4. Otherwise use the last good copy if younger than max_stale_days
     -> status "stale".
  5. Otherwise apply `then`: "skip" -> status "skipped", no entries;
     "stop" -> raise BuildStopped.
"""
from __future__ import annotations

import json
import os
import socket
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .model import Entry, Source, to_entries

USER_AGENT = os.environ.get(
    "IPOWNERS_USER_AGENT", "ip-owners-builder/0.1 (+https://github.com/)"
)


class BuildStopped(Exception):
    pass


class SourceError(Exception):
    pass


@dataclass
class Result:
    source: Source
    status: str  # fresh | stale | skipped | static | generated
    entries: list[Entry] = field(default_factory=list)
    fetched_at: Optional[float] = None
    error: Optional[str] = None
    warnings: list[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.entries)


def http_get(url: str, timeout: int = 60) -> bytes:
    """GET a URL. Two pseudo-URLs are also supported:
    `dns:hostname` resolves to the host's addresses, one per line;
    `whois:server/query` sends `query` to a whois server on port 43."""
    if url.startswith("whois:"):
        server, query = url[6:].split("/", 1)
        with socket.create_connection((server, 43), timeout=timeout) as sock:
            sock.sendall(query.encode() + b"\r\n")
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
        return b"".join(chunks)
    if url.startswith("dns:"):
        host = url[4:]
        try:
            infos = socket.getaddrinfo(host, None)
        except socket.gaierror as e:
            raise SourceError(f"DNS lookup failed for {host}: {e}") from e
        addrs = sorted({i[4][0] for i in infos})
        return "\n".join(addrs).encode()
    headers = {"User-Agent": USER_AGENT}
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if r.status != 200:
            raise SourceError(f"HTTP {r.status} from {url}")
        return r.read()


class Cache:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _meta_path(self, sid: str) -> Path:
        return self.root / f"{sid}.meta.json"

    def load(self, sid: str):
        meta_p = self._meta_path(sid)
        if not meta_p.exists():
            return None
        meta = json.loads(meta_p.read_text())
        bodies = []
        for i in range(meta["parts"]):
            p = self.root / f"{sid}.{i}.raw"
            if not p.exists():
                return None
            bodies.append(p.read_bytes())
        return meta, bodies

    def save(self, sid: str, bodies: list[bytes], count: int, fetched_at: float):
        for i, b in enumerate(bodies):
            tmp = self.root / f"{sid}.{i}.raw.tmp"
            tmp.write_bytes(b)
            tmp.replace(self.root / f"{sid}.{i}.raw")
        meta = {"fetched_at": fetched_at, "count": count, "parts": len(bodies)}
        tmp = self._meta_path(sid).with_suffix(".tmp")
        tmp.write_text(json.dumps(meta))
        tmp.replace(self._meta_path(sid))


def _parse(source: Source, bodies: list[bytes]) -> list[Entry]:
    try:
        return to_entries(source, source.parse(bodies, source))
    except Exception as e:  # malformed upstream data
        raise SourceError(f"parse error: {type(e).__name__}: {e}") from e


def _check(source: Source, entries: list[Entry], bodies: list[bytes], previous_count):
    n = len(entries)
    if n < source.min_entries:
        raise SourceError(f"only {n} entries (minimum {source.min_entries})")
    if source.max_shrink is not None and previous_count:
        if n < previous_count * (1 - source.max_shrink):
            raise SourceError(
                f"{n} entries, down from {previous_count} "
                f"(more than {source.max_shrink:.0%} shrink)"
            )
    if source.upstream_age_days and source.max_upstream_age_days is not None:
        age = source.upstream_age_days(bodies)
        if age is not None and age > source.max_upstream_age_days:
            raise SourceError(
                f"upstream not updated for {age:.0f} days "
                f"(limit {source.max_upstream_age_days})"
            )


def fetch_source(
    source: Source,
    cache: Cache,
    now: Optional[float] = None,
    getter=http_get,
    offline: bool = False,
) -> Result:
    now = now or time.time()
    cached = cache.load(source.id)
    prev_count = cached[0]["count"] if cached else None

    error = None
    if offline:
        error = "offline mode"
    else:
        try:
            if source.fetch:
                bodies = source.fetch(source, getter)
            else:
                bodies = [getter(u) for u in source.urls]
            entries = _parse(source, bodies)
            _check(source, entries, bodies, prev_count)
            cache.save(source.id, bodies, len(entries), now)
            return Result(source, "fresh", entries, fetched_at=now)
        except Exception as e:
            error = f"{type(e).__name__}: {e}" if not isinstance(e, SourceError) else str(e)

    if cached:
        meta, bodies = cached
        age_days = (now - meta["fetched_at"]) / 86400
        if age_days <= source.max_stale_days:
            try:
                entries = _parse(source, bodies)
                return Result(
                    source, "stale", entries, fetched_at=meta["fetched_at"],
                    error=error,
                    warnings=[f"using cached copy {age_days:.1f} days old: {error}"],
                )
            except SourceError as e:
                error = f"{error}; cached copy unusable: {e}"
        else:
            error = f"{error}; cached copy too old ({age_days:.0f} days)"

    if source.then == "skip":
        return Result(source, "skipped", [], error=error,
                      warnings=[f"skipped: {error}"])
    raise BuildStopped(f"{source.id}: {error}")
