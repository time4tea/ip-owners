"""Core types: categories, trust levels, entries and source definitions."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

# Categories, highest tie-break priority first.
# Ties only matter when two entries cover the same range with the same
# protection, prefix length and trust (see merge.winner_key).
CATEGORIES = [
    "bogon",
    "malware-c2",
    "search-crawler",
    "social-crawler",
    "ai-user-fetch",
    "ai-crawler",
    "monitoring",
    "webhook",
    "ci",
    "scanner",
    "tor",
    "privacy-relay",
    "isp",
    "cdn-proxy",
    "cloud",
]
CATEGORY_INDEX = {c: i for i, c in enumerate(CATEGORIES)}

# "This address is used by service X" claims. When an *official* source makes
# one of these claims, no third-party or community source can override it,
# however specific its range (e.g. a community /32 inside a Googlebot range).
# Generic space claims (cloud, cdn-proxy, isp) are not protected, so a
# malware or Tor /32 inside a cloud range still shows as malware or Tor.
PROTECTED = {
    "search-crawler",
    "social-crawler",
    "ai-user-fetch",
    "ai-crawler",
    "monitoring",
    "webhook",
    "ci",
    "scanner",
    "tor",
    "privacy-relay",
}

# official:    an organisation publishing its own addresses (Google, AWS, Apple
#              relay, Tor Project's exit list, geofeeds)
# third-party: a reputable organisation publishing other people's addresses
#              (abuse.ch Feodo Tracker)
# community:   volunteer-maintained lists with unstated sourcing
TRUST = {"official": 3, "third-party": 2, "community": 1}

ON_FAIL = {"stop", "skip"}


@dataclass(frozen=True)
class Entry:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    category: str
    owner: str
    service: Optional[str] = None
    region: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    rank: int = 0  # tie-break within one source: lower wins


@dataclass
class Source:
    """One upstream list.

    parse(bodies, source) -> iterable of dicts with at least "network";
    any of category/owner/service/region/country/city/rank may be set per
    row, otherwise the source's defaults apply.
    """

    id: str
    name: str
    urls: list[str]
    parse: Callable[[list[bytes], "Source"], Iterable[dict]]
    category: str
    owner: str
    license: str
    trust: str = "official"
    service: Optional[str] = None
    homepage: Optional[str] = None
    # Failure policy: use the cached copy for up to max_stale_days, then
    # either stop the build or skip the source.
    max_stale_days: int = 30
    then: str = "stop"
    min_entries: int = 1
    max_shrink: Optional[float] = 0.5  # fail if count drops by more than this
    # weak: entries never win against any non-weak overlapping entry; they
    # only appear in tags (GitHub Actions = most of Azure).
    weak: bool = False
    # Optional custom fetch: fetch(source, http_get) -> list[bytes]
    fetch: Optional[Callable] = None
    # Optional freshness check on the fetched bodies: returns age in days or None
    upstream_age_days: Optional[Callable[[list[bytes]], Optional[float]]] = None
    max_upstream_age_days: Optional[int] = None
    verified: bool = True  # URL/format confirmed against the live source
    notes: Optional[str] = None
    static_file: Optional[str] = None
    last_verified: Optional[str] = None

    def __post_init__(self):
        if self.category not in CATEGORY_INDEX:
            raise ValueError(f"{self.id}: unknown category {self.category}")
        if self.trust not in TRUST:
            raise ValueError(f"{self.id}: unknown trust {self.trust}")
        if self.then not in ON_FAIL:
            raise ValueError(f"{self.id}: then must be stop or skip")

    def attribution(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "url": self.homepage or (self.urls[0] if self.urls else ""),
            "license": self.license,
            "trust": self.trust,
        }


def to_entries(source: Source, rows: Iterable[dict]) -> list[Entry]:
    out = []
    bad = []
    for row in rows:
        net = row.get("network")
        try:
            network = ipaddress.ip_network(str(net).strip(), strict=False)
        except ValueError:
            bad.append(net)
            continue
        category = row.get("category") or source.category
        if category not in CATEGORY_INDEX:
            raise ValueError(f"{source.id}: unknown category {category}")
        out.append(
            Entry(
                network=network,
                category=category,
                owner=row.get("owner") or source.owner,
                service=row.get("service") or source.service,
                region=row.get("region") or None,
                country=(row.get("country") or None),
                city=row.get("city") or None,
                rank=row.get("rank", 0),
            )
        )
    # A few odd rows are tolerated; many means the format has changed.
    if bad and len(bad) > max(5, 0.01 * (len(out) + len(bad))):
        raise ValueError(f"{len(bad)} rows are not IP ranges, e.g. {bad[0]!r}")
    return out
