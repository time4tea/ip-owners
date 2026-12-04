import json
import time

import maxminddb
import pytest

from ipowners.build import MMDB_NAME, all_sources, build
from ipowners.fetch import BuildStopped

from fixtures import getter


def quiet(*a, **k):
    pass


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("dist")
    cache = tmp_path_factory.mktemp("cache")
    manifest = build(out, cache, getter=getter(), log=quiet)
    db = maxminddb.open_database(str(out / MMDB_NAME))
    yield out, manifest, db
    db.close()


def look(db, ip):
    rec = db.get(ip)
    assert rec is not None, f"{ip} not found"
    return rec


def test_every_source_used(built):
    _, manifest, _ = built
    bad = {s["id"]: s["status"] for s in manifest["sources"]
           if s["status"] not in ("fresh", "static", "generated")}
    assert not bad


def test_specific_crawler_beats_cloud(built):
    rec = look(built[2], "66.249.66.10")
    assert rec["category"] == "search-crawler"
    assert rec["service"] == "googlebot"
    assert rec["source"]["id"] == "google-googlebot"


def test_community_cannot_override_official_service(built):
    rec = look(built[2], "66.249.66.1")  # community scanner /32 inside Googlebot
    assert rec["service"] == "googlebot"
    assert "scanner:openfilters-scanners" in rec["tags"]


def test_third_party_cannot_override_official_service(built):
    rec = look(built[2], "66.249.65.5")  # Feodo /32 inside Googlebot
    assert rec["service"] == "googlebot"
    assert "malware-c2:feodo-tracker" in rec["tags"]


def test_malware_and_tor_beat_cloud(built):
    db = built[2]
    assert look(db, "3.20.20.20")["category"] == "malware-c2"
    assert look(db, "3.20.20.20")["service"] == "qakbot"
    assert look(db, "3.10.10.10")["category"] == "tor"
    assert look(db, "3.10.10.11")["category"] == "cloud"


def test_aws_service_priority(built):
    db = built[2]
    assert look(db, "3.5.0.1")["category"] == "ci"           # CODEBUILD
    assert look(db, "3.6.0.1")["service"] == "ec2"           # EC2 beats AMAZON
    assert look(db, "3.6.0.1")["region"] == "eu-west-2"
    assert look(db, "54.243.31.200")["category"] == "monitoring"


def test_privacy_relay_beats_cdn(built):
    rec = look(built[2], "104.25.0.5")
    assert rec["category"] == "privacy-relay"
    assert rec["country"] == "GB" and rec["city"] == "London"
    assert "cdn-proxy:cloudflare" in rec["tags"]
    assert look(built[2], "104.17.0.1")["category"] == "cdn-proxy"


def test_weak_source_only_in_tags(built):
    db = built[2]
    rec = look(db, "20.5.0.1")
    assert rec["category"] == "cloud" and rec["owner"] == "microsoft"
    assert "ci:github-actions" in rec["tags"]
    rec = look(db, "4.148.0.1")  # only in GitHub's list
    assert rec["category"] == "ci" and rec["owner"] == "github"


def test_scanners_and_static(built):
    db = built[2]
    rec = look(db, "71.6.150.1")
    assert rec["category"] == "scanner" and rec["owner"] == "shodan"
    assert rec["source"]["trust"] == "community"
    assert look(db, "167.94.138.5")["owner"] == "censys"
    assert built[2].get("1.1.1.1") is None


def test_ipv6_and_bogons(built):
    db = built[2]
    assert look(db, "2001:4860:4801:10::1")["service"] == "googlebot"
    assert look(db, "10.1.2.3")["category"] == "bogon"
    assert look(db, "2606:4700::1")["owner"] == "cloudflare"
    assert db.get("8.8.4.4") is None


def test_metadata_and_files(built):
    out, manifest, db = built
    assert db.metadata().database_type == "IP-Owners"
    assert "Each record's `source`" in db.metadata().description["en"]
    for name in ("sources.json", "SOURCES.md", "CHANGES.md", "SHA256SUMS"):
        assert (out / name).exists()
    assert json.loads((out / "sources.json").read_text())["sources"]


def test_failure_policies(tmp_path):
    cache = tmp_path / "cache"
    build(tmp_path / "a", cache, getter=getter(), log=quiet)

    # Down, but cached copy is fresh enough -> stale
    m = build(tmp_path / "b", cache, getter=getter(fail={"https://openai.com/gptbot.json"}), log=quiet)
    assert {s["id"]: s["status"] for s in m["sources"]}["openai-gptbot"] == "stale"

    # Cache too old for a "stop" source -> build stops
    later = time.time() + 40 * 86400
    with pytest.raises(BuildStopped):
        build(tmp_path / "c", cache, getter=getter(fail={"https://openai.com/gptbot.json"}),
              now=later, log=quiet)

    # Cache too old for a "skip" source -> skipped, build continues
    m = build(tmp_path / "d", cache, getter=getter(fail={"https://ohdear.app/used-ips"}),
              now=time.time() + 40 * 86400, log=quiet)
    assert {s["id"]: s["status"] for s in m["sources"]}["ohdear"] == "skipped"


def test_garbage_is_a_failure(tmp_path):
    from fixtures import bodies
    data = bodies()
    data["https://www.cloudflare.com/ips-v4"] = b"<html>Service unavailable</html>"
    with pytest.raises(BuildStopped):  # no cache, cloudflare is a stop source
        build(tmp_path / "x", tmp_path / "cache", getter=getter(data), log=quiet)


def test_shrink_is_a_failure(tmp_path):
    from ipowners import parsers
    from ipowners.model import Source

    def src():
        return Source("demo", "Demo", ["https://example.test/list"], parsers.plain_list,
                      "cloud", "demo", "test", max_stale_days=30, then="stop")

    def get(n):
        return lambda url, timeout=60: "\n".join(f"10.0.{i}.0/24" for i in range(n)).encode()

    cache = tmp_path / "cache"
    build(tmp_path / "a", cache, getter=get(100), sources=[src()], log=quiet)
    m = build(tmp_path / "b", cache, getter=get(60), sources=[src()], log=quiet)
    assert m["sources"][0]["status"] == "fresh"          # 40% drop: allowed
    m = build(tmp_path / "c", cache, getter=get(20), sources=[src()], log=quiet)
    s = m["sources"][0]
    assert s["status"] == "stale" and "shrink" in s["error"]  # 67% drop: rejected
    assert s["entries"] == 60                                # last good copy used


def test_static_files_valid():
    ids = [s.id for s in all_sources()]
    assert len(ids) == len(set(ids)), "duplicate source ids"


def test_meta_from_irr_route_objects(built):
    db = built[2]
    rec = look(db, "69.171.250.10")
    assert rec["category"] == "social-crawler" and rec["owner"] == "meta"
    assert rec["source"]["id"] == "meta-as32934"
    assert look(db, "2a03:2880:f000::1")["owner"] == "meta"
    assert db.get("8.8.8.8") is None  # other origins in the reply are ignored


def test_irr_maintainer_filter():
    from ipowners.parsers import irr_routes
    body = (b"route: 1.0.0.0/24\norigin: AS1\nmnt-by: MAINT-GOOD\n\n"
            b"route: 2.0.0.0/24\norigin: AS1\nmnt-by: SOMEONE-ELSE\n")
    got = [r["network"] for r in irr_routes(1, maintainers=["maint-good"])([body], None)]
    assert got == ["1.0.0.0/24"]


def test_anthropic_beats_aws(built):
    rec = look(built[2], "216.73.217.131")
    assert rec["category"] == "ai-crawler" and rec["owner"] == "anthropic"
