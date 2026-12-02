"""Hand-maintained sources (data/static/*.yaml) and generated bogons."""
from __future__ import annotations

import datetime as dt
from pathlib import Path

import yaml

from .model import Source

STATIC_DIR = Path(__file__).resolve().parent.parent / "data" / "static"
STALE_WARN_DAYS = 90

REQUIRED = {"id", "name", "owner", "category", "url", "license", "last_verified", "networks"}


def _static_parse(doc):
    def parse(bodies, source):
        for item in doc["networks"]:
            if isinstance(item, str):
                yield {"network": item}
            else:
                yield dict(item)
    return parse


def load_static(directory: Path = STATIC_DIR) -> list[Source]:
    sources = []
    for path in sorted(Path(directory).glob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        missing = REQUIRED - doc.keys()
        if missing:
            raise ValueError(f"{path.name}: missing {sorted(missing)}")
        sources.append(
            Source(
                id=doc["id"],
                name=doc["name"],
                urls=[],
                homepage=doc["url"],
                parse=_static_parse(doc),
                category=doc["category"],
                owner=doc["owner"],
                service=doc.get("service"),
                license=doc["license"],
                trust=doc.get("trust", "official"),
                min_entries=1,
                max_shrink=None,
                static_file=path.name,
                last_verified=str(doc["last_verified"]),
                notes=doc.get("notes"),
            )
        )
    return sources


def static_age_days(source: Source, today: dt.date | None = None) -> int:
    today = today or dt.date.today()
    return (today - dt.date.fromisoformat(source.last_verified)).days


# Special-purpose ranges from the IANA IPv4/IPv6 special-purpose registries
# that should never be the source of public internet traffic. IPv4-compatible
# and IPv4-mapped IPv6 space is deliberately left out: in an MMDB those
# prefixes hold the IPv4 tree.
BOGONS = [
    ("0.0.0.0/8", "this-network"),
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "shared-cgnat"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "ietf-protocol"),
    ("192.0.2.0/24", "documentation"),
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "benchmarking"),
    ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("100::/64", "discard-only"),
    ("2001:db8::/32", "documentation"),
    ("3fff::/20", "documentation"),
    ("fc00::/7", "unique-local"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
]


def bogon_source() -> Source:
    def parse(bodies, source):
        for net, service in BOGONS:
            yield {"network": net, "service": service}

    return Source(
        id="bogons",
        name="IANA special-purpose address registries",
        urls=[],
        homepage="https://www.iana.org/assignments/iana-ipv4-special-registry/",
        parse=parse,
        category="bogon",
        owner="iana",
        license="Public registry data",
        max_shrink=None,
    )
