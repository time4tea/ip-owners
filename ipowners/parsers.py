"""Parsers for each upstream format.

Every parser has the signature parse(bodies: list[bytes], source) and yields
dicts with "network" plus optional category/owner/service/region/country/
city/rank overrides. Parsers should be strict about structure (raise on a
format change) so that a changed upstream fails loudly instead of silently
returning nothing.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import tarfile
import time
from typing import Iterable


def _text(body: bytes) -> str:
    return body.decode("utf-8-sig", errors="replace")


def _is_net(s: str) -> bool:
    try:
        ipaddress.ip_network(s.strip(), strict=False)
        return True
    except ValueError:
        return False


# --- generic ---------------------------------------------------------------

def plain_list(bodies, source):
    """One address or CIDR per line; '#' comments and blank lines ignored.
    Non-address lines are an error (catches HTML error pages)."""
    for body in bodies:
        for line in _text(body).splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if not _is_net(line):
                raise ValueError(f"not an IP/CIDR: {line[:80]!r}")
            yield {"network": line}


def json_any(bodies, source):
    """Collect every string in a JSON document that is an IP or CIDR.
    For providers whose JSON layout isn't documented; min_entries guards it."""
    def walk(v):
        if isinstance(v, str):
            if _is_net(v):
                yield {"network": v.strip()}
        elif isinstance(v, list):
            for x in v:
                yield from walk(x)
        elif isinstance(v, dict):
            for x in v.values():
                yield from walk(x)
    for body in bodies:
        yield from walk(json.loads(body))


def google_style(bodies, source):
    """{"prefixes": [{"ipv4Prefix"|"ipv6Prefix": ..., "scope"?: ...}]}
    Used by Google, Bing, Apple, OpenAI, Perplexity, Common Crawl."""
    for body in bodies:
        data = json.loads(body)
        for p in data["prefixes"]:
            net = p.get("ipv4Prefix") or p.get("ipv6Prefix")
            row = {"network": net}
            if p.get("scope") and p["scope"] != "global":
                row["region"] = p["scope"]
            yield row


def geofeed(bodies, source):
    """RFC 8805: prefix,country,region,city,postal"""
    for body in bodies:
        for row in csv.reader(io.StringIO(_text(body))):
            if not row or row[0].lstrip().startswith("#"):
                continue
            prefix = row[0].strip()
            if not _is_net(prefix):
                raise ValueError(f"not an IP/CIDR: {prefix[:80]!r}")
            out = {"network": prefix}
            if len(row) > 1 and row[1].strip():
                out["country"] = row[1].strip().upper()
            if len(row) > 2 and row[2].strip():
                out["region"] = row[2].strip()
            if len(row) > 3 and row[3].strip():
                out["city"] = row[3].strip()
            yield out


def irr_routes(asn, maintainers=None):
    """route:/route6: objects from an IRR whois query (`-i origin ASn`).

    Keeps only objects whose origin is the given AS. Anyone can register a
    route object claiming any origin, so `maintainers` (mnt-by values) can
    restrict it to objects the network maintains itself."""
    want = f"AS{asn}".upper()
    allowed = {m.upper() for m in maintainers} if maintainers else None

    def parse(bodies, source):
        found = 0
        for block in re.split(r"\n\s*\n", _text(bodies[0])):
            attrs = {}
            for line in block.splitlines():
                if ":" in line and not line.startswith((" ", "\t", "%", "#")):
                    k, v = line.split(":", 1)
                    attrs.setdefault(k.strip().lower(), []).append(v.strip())
            prefix = (attrs.get("route") or attrs.get("route6") or [None])[0]
            if not prefix:
                continue
            found += 1
            if (attrs.get("origin") or [""])[0].upper() != want:
                continue
            if allowed and not allowed & {m.upper() for m in attrs.get("mnt-by", [])}:
                continue
            if not _is_net(prefix):
                raise ValueError(f"not an IP/CIDR: {prefix[:80]!r}")
            yield {"network": prefix}
        if not found:
            raise ValueError(f"no route objects in whois reply for {want}")
    return parse


# --- clouds ----------------------------------------------------------------

AWS_SERVICES = {
    # service -> (category, rank); lower rank wins within AWS
    "CODEBUILD": ("ci", 0),
    "ROUTE53_HEALTHCHECKS": ("monitoring", 0),
    "ROUTE53_HEALTHCHECKS_PUBLISHING": ("monitoring", 0),
    "CLOUDFRONT": ("cdn-proxy", 0),
    "CLOUDFRONT_ORIGIN_FACING": ("cdn-proxy", 1),
    "GLOBALACCELERATOR": ("cdn-proxy", 2),
    "EC2": ("cloud", 0),
    "AMAZON": ("cloud", 9),
}


def aws(bodies, source):
    data = json.loads(bodies[0])
    rows = [(p["ip_prefix"], p) for p in data["prefixes"]]
    rows += [(p["ipv6_prefix"], p) for p in data["ipv6_prefixes"]]
    for net, p in rows:
        svc = p["service"]
        category, rank = AWS_SERVICES.get(svc, ("cloud", 5))
        region = p.get("region")
        yield {
            "network": net,
            "category": category,
            "service": svc.lower().replace("_", "-"),
            "region": None if region == "GLOBAL" else region,
            "rank": rank,
        }


def oracle(bodies, source):
    data = json.loads(bodies[0])
    for region in data["regions"]:
        for c in region["cidrs"]:
            yield {"network": c["cidr"], "region": region["region"]}


AZURE_DOWNLOAD_PAGE = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
_AZURE_JSON_RE = re.compile(
    r"https://download\.microsoft\.com/download/[^\"'\s<>]*?ServiceTags_Public_\d{8}\.json"
)


def azure_fetch(source, getter):
    """The Service Tags file has a dated URL; find it on the download page."""
    page = _text(getter(AZURE_DOWNLOAD_PAGE))
    m = _AZURE_JSON_RE.search(page)
    if not m:
        raise ValueError("no ServiceTags_Public_*.json link on the download page")
    return [getter(m.group(0))]


def azure(bodies, source):
    data = json.loads(bodies[0])
    for v in data["values"]:
        name = v["name"]
        props = v["properties"]
        if name.startswith("AzureCloud."):
            row = {"category": "cloud", "service": "azure", "region": props.get("region") or None}
        elif name == "ApplicationInsightsAvailability":
            row = {"category": "monitoring", "service": "availability-tests"}
        else:
            continue
        for net in props["addressPrefixes"]:
            yield {"network": net, **row}


def fastly(bodies, source):
    data = json.loads(bodies[0])
    for net in data["addresses"] + data.get("ipv6_addresses", []):
        yield {"network": net}


# --- CI / SaaS ---------------------------------------------------------------

GITHUB_KEYS = {
    "actions": ("ci", "actions"),
    "actions_macos": ("ci", "actions-macos"),
    "hooks": ("webhook", "hooks"),
    "dependabot": ("ci", "dependabot"),
}


def github_meta(keys):
    def parse(bodies, source):
        data = json.loads(bodies[0])
        found = False
        for key in keys:
            if key not in data:
                continue
            found = True
            category, service = GITHUB_KEYS[key]
            for net in data[key]:
                yield {"network": net, "category": category, "service": service}
        if not found:
            raise ValueError(f"none of {keys} in GitHub meta")
    return parse


def atlassian(bodies, source):
    data = json.loads(bodies[0])
    for item in data["items"]:
        directions = item.get("direction") or ["egress"]
        if "egress" not in directions:
            continue
        products = item.get("product") or []
        yield {
            "network": item["cidr"],
            "service": ",".join(sorted(products)) or None,
            "region": ",".join(item.get("region") or []) or None,
        }


def datadog(bodies, source):
    data = json.loads(bodies[0])
    sections = {"synthetics": ("monitoring", "synthetics"), "webhooks": ("webhook", "webhooks")}
    for key, (category, service) in sections.items():
        sec = data[key]
        for net in sec.get("prefixes_ipv4", []) + sec.get("prefixes_ipv6", []):
            yield {"network": net, "category": category, "service": service}


# --- threat / reputation -------------------------------------------------------

def feodo(bodies, source):
    data = json.loads(bodies[0])
    if not isinstance(data, list):
        raise ValueError("expected a JSON list")
    for row in data:
        yield {
            "network": row["ip_address"],
            "service": (row.get("malware") or "").lower() or None,
            "country": row.get("country") or None,
        }


def openfilters_fetch(source, getter):
    return [getter(source.urls[0])]


def _open_tar(body: bytes):
    return tarfile.open(fileobj=io.BytesIO(body), mode="r:gz")


def openfilters(bodies, source):
    """GitHub tarball of OpenFilters/internet-scanners; one file per
    organisation under cidr/. Owner = file name."""
    found = 0
    with _open_tar(bodies[0]) as tar:
        for m in tar.getmembers():
            parts = m.name.split("/")
            if not m.isfile() or len(parts) != 3 or parts[1] != "cidr":
                continue
            owner = re.sub(r"\.(txt|cidr|list)$", "", parts[2]).lower()
            f = tar.extractfile(m)
            found += 1
            for line in _text(f.read()).splitlines():
                line = line.split("#", 1)[0].strip()
                if line and _is_net(line):
                    yield {"network": line, "owner": owner, "service": "internet-scanning"}
    if not found:
        raise ValueError("no files under cidr/ in the archive (layout changed?)")


def tarball_age_days(bodies) -> float | None:
    """GitHub archive members carry the commit time as their mtime."""
    with _open_tar(bodies[0]) as tar:
        newest = max((m.mtime for m in tar.getmembers()), default=None)
    return None if newest is None else (time.time() - newest) / 86400
