"""Resolve overlapping ranges into one record per address.

Every input range is turned into an integer interval. A sweep over all
interval boundaries splits the address space into pieces where the set of
matching entries is constant; for each piece the winner is chosen by
`winner_key`, and every matching (category, source) pair is kept in `tags`.

Winner order (highest first):
  1. not weak        - weak sources (GitHub Actions) only ever appear in tags
  2. protected       - an official "used by service X" claim beats any
                       non-protected entry, whatever its prefix length
  3. prefix length   - more specific wins
  4. trust           - official > third-party > community
  5. category        - model.CATEGORIES order
  6. rank            - per-row tie-break inside one source (lower wins)
  7. input order     - final deterministic tie-break
"""
from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from typing import Iterable

from .model import CATEGORY_INDEX, PROTECTED, TRUST, Entry, Source


def winner_key(entry: Entry, source: Source, order: int):
    protected = (
        source.trust == "official" and entry.category in PROTECTED and not source.weak
    )
    return (
        not source.weak,
        protected,
        entry.network.prefixlen,
        TRUST[source.trust],
        -CATEGORY_INDEX[entry.category],
        -entry.rank,
        -order,
    )


def make_record(entry: Entry, source: Source, tags: list[str]) -> dict:
    rec = {"category": entry.category, "owner": entry.owner}
    for k in ("service", "region", "country", "city"):
        v = getattr(entry, k)
        if v:
            rec[k] = v
    rec["source"] = source.attribution()
    rec["tags"] = tags
    return rec


def resolve(items: Iterable[tuple[Entry, Source]]):
    """Return [(network, record)] with no overlapping networks."""
    out = []
    by_family = defaultdict(list)
    for item in items:
        by_family[item[0].network.version].append(item)
    for version in sorted(by_family):
        out.extend(_resolve_family(by_family[version], version))
    return out


def _resolve_family(items, version):
    addr_cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    keys = []
    events = defaultdict(list)
    for i, (entry, source) in enumerate(items):
        net = entry.network
        start = int(net.network_address)
        end = int(net.broadcast_address)
        keys.append(winner_key(entry, source, i))
        events[start].append(i)
        events[end + 1].append(~i)  # ~i marks removal

    positions = sorted(events)
    active: set[int] = set()
    segments = []  # (start, end, record_json)
    record_cache: dict[tuple, str] = {}

    for pos_i, pos in enumerate(positions):
        for ev in events[pos]:
            if ev >= 0:
                active.add(ev)
            else:
                active.discard(~ev)
        if not active or pos_i + 1 == len(positions):
            continue
        seg_end = positions[pos_i + 1] - 1
        win = max(active, key=keys.__getitem__)
        entry, source = items[win]
        tags = tuple(sorted({f"{items[j][0].category}:{items[j][1].id}" for j in active}))
        ck = (win, tags)
        rec_json = record_cache.get(ck)
        if rec_json is None:
            rec_json = json.dumps(make_record(entry, source, list(tags)), sort_keys=True)
            record_cache[ck] = rec_json
        if segments and segments[-1][2] == rec_json and segments[-1][1] + 1 == pos:
            segments[-1] = (segments[-1][0], seg_end, rec_json)
        else:
            segments.append((pos, seg_end, rec_json))

    out = []
    records: dict[str, dict] = {}
    for start, end, rec_json in segments:
        rec = records.get(rec_json)
        if rec is None:
            rec = records[rec_json] = json.loads(rec_json)
        for net in ipaddress.summarize_address_range(addr_cls(start), addr_cls(end)):
            out.append((net, rec))
    return out
