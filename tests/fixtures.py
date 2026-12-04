"""Sample upstream bodies in each source's format, for offline tests."""
import io
import json
import tarfile
import time

from ipowners.parsers import AZURE_DOWNLOAD_PAGE

G = "https://developers.google.com/static/search/apis/ipranges/"
AZURE_JSON = "https://download.microsoft.com/download/7/1/d/abc/ServiceTags_Public_20261130.json"


def google_json(prefixes, scope=None):
    out = []
    for p in prefixes:
        d = {"ipv6Prefix" if ":" in p else "ipv4Prefix": p}
        if scope:
            d["scope"] = scope
        out.append(d)
    return json.dumps({"creationTime": "2026-12-01T00:00:00", "prefixes": out}).encode()


def openfilters_tar(mtime=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        files = {
            "internet-scanners-main/cidr/shodan": "198.20.69.0/24\n" + "".join(
                f"71.6.{i}.0/24\n" for i in range(140, 240)),
            # community /32 inside Googlebot's range: must not win
            "internet-scanners-main/cidr/badlist": "66.249.66.1/32\n",
            "internet-scanners-main/inactive/old": "1.1.1.0/24\n",
            "internet-scanners-main/README.md": "hi",
        }
        for name, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = mtime or time.time() - 86400
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def bodies():
    return {
        G + "googlebot.json": google_json([f"66.249.{i}.0/27" for i in range(64, 90)] + ["2001:4860:4801:10::/64"]),
        G + "special-crawlers.json": google_json(["66.249.90.0/27"]),
        G + "user-triggered-fetchers.json": google_json(["74.125.210.0/27"]),
        "https://www.bing.com/toolbox/bingbot.json": google_json([f"157.55.39.{i}/32" for i in range(0, 10)]),
        "https://search.developer.apple.com/applebot.json": google_json(["17.241.75.0/24"]),
        "https://claude.com/crawling/bots.json": json.dumps(
            {"prefixes": [{"ipv4Prefix": "216.73.216.0/22"}, {"ipv4Prefix": "34.162.46.92"}]}).encode(),
        "https://openai.com/gptbot.json": google_json(["20.171.206.0/24"]),
        "https://openai.com/searchbot.json": google_json(["20.42.10.176/28"]),
        "https://openai.com/chatgpt-user.json": google_json(["23.98.142.176/28"]),
        "https://www.perplexity.com/perplexitybot.json": google_json(["107.20.236.150/32"]),
        "https://www.perplexity.com/perplexity-user.json": google_json(["44.208.221.197/32"]),
        "https://index.commoncrawl.org/ccbot.json": google_json(["18.97.9.168/29"]),
        "https://www.cloudflare.com/ips-v4": b"\n".join(
            x.encode() for x in ["173.245.48.0/20", "103.21.244.0/22", "104.16.0.0/13", "104.24.0.0/14",
                                 "172.64.0.0/13", "131.0.72.0/22", "141.101.64.0/18", "108.162.192.0/18",
                                 "190.93.240.0/20", "188.114.96.0/20"]),
        "https://www.cloudflare.com/ips-v6": b"2400:cb00::/32\n2606:4700::/32\n",
        "https://api.fastly.com/public-ip-list": json.dumps(
            {"addresses": ["151.101.0.0/16"], "ipv6_addresses": ["2a04:4e40::/32"]}).encode(),
        "https://ip-ranges.amazonaws.com/ip-ranges.json": json.dumps({
            "prefixes":
                [{"ip_prefix": f"3.{i}.0.0/16", "region": "eu-west-2", "service": s}
                 for i in range(0, 256) for s in ("AMAZON", "EC2")]
                + [{"ip_prefix": f"13.{i}.0.0/16", "region": "us-east-1", "service": "AMAZON"} for i in range(0, 256)]
                + [{"ip_prefix": f"15.{i}.0.0/16", "region": "us-east-1", "service": "AMAZON"} for i in range(0, 256)]
                + [{"ip_prefix": "216.73.208.0/20", "region": "us-east-2", "service": "AMAZON"}]
                + [{"ip_prefix": "3.5.0.0/24", "region": "eu-west-2", "service": "CODEBUILD"},
                   {"ip_prefix": "54.243.31.192/26", "region": "GLOBAL", "service": "ROUTE53_HEALTHCHECKS"},
                   {"ip_prefix": "13.32.0.0/15", "region": "GLOBAL", "service": "CLOUDFRONT"}],
            "ipv6_prefixes": [{"ipv6_prefix": "2600:1f00::/24", "region": "us-east-1", "service": "AMAZON"}],
        }).encode(),
        "https://www.gstatic.com/ipranges/cloud.json": google_json(
            [f"34.{i}.0.0/16" for i in range(60, 170)], scope="us-east1"),
        AZURE_DOWNLOAD_PAGE: f'<a href="{AZURE_JSON}">download</a>'.encode(),
        AZURE_JSON: json.dumps({"values": [
            {"name": "AzureCloud.westeurope", "properties": {"region": "westeurope", "addressPrefixes":
                [f"20.{i}.0.0/16" for i in range(0, 256)] + [f"40.{i}.0.0/16" for i in range(0, 256)]
                + [f"52.{i}.0.0/16" for i in range(0, 256)] + [f"51.{i}.0.0/16" for i in range(0, 256)]}},
            {"name": "ApplicationInsightsAvailability", "properties": {"region": "", "addressPrefixes": ["13.86.97.224/27"]}},
            {"name": "Storage", "properties": {"region": "", "addressPrefixes": ["9.9.9.0/24"]}},
        ]}).encode(),
        "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json": json.dumps({"regions": [
            {"region": "uk-london-1", "cidrs": [{"cidr": f"132.145.{i}.0/24", "tags": ["OCI"]} for i in range(60)]}]}).encode(),
        "https://www.digitalocean.com/geo/google.csv": "\n".join(
            f"64.225.{i}.0/24,GB,GB-ENG,London," for i in range(0, 120)).encode(),
        "https://geoip.linode.com/": b"# comment\n172.104.0.0/24,DE,DE-HE,Frankfurt,\n",
        "https://api.github.com/meta": json.dumps({
            "hooks": ["192.30.252.0/22", "140.82.112.0/20"],
            # Same as Azure ranges (weak: must lose to Azure) plus one not in Azure
            "actions": [f"20.{i}.0.0/16" for i in range(0, 120)] + ["4.148.0.0/16"],
            "actions_macos": ["13.105.117.0/24"],
        }).encode(),
        "dns:all.knownips.circleci.com": b"18.214.70.5\n34.193.97.64\n",
        "dns:nat.travisci.net": b"34.66.25.221\n35.184.226.236\n",
        "https://www.appveyor.com/ips.json": json.dumps(["104.197.110.30", "67.225.164.38"]).encode(),
        "https://my.pingdom.com/probes/ipv4": "\n".join(f"5.172.196.{i}" for i in range(1, 30)).encode(),
        "https://my.pingdom.com/probes/ipv6": b"2a02:6ea0:c305::4041\n",
        "https://incidents.betterstack.com/ips.txt": "\n".join(f"45.32.128.{i}" for i in range(1, 20)).encode(),
        "https://ohdear.app/used-ips": b"159.89.215.137\n",
        "https://app.statuscake.com/Workfloor/Locations.php?format=json": json.dumps(
            {f"loc{i}": {"ip": f"37.235.48.{i}", "country": "UK"} for i in range(1, 30)}).encode(),
        "https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt": "\n".join(
            f"69.162.124.{i}" for i in range(224, 240)).encode(),
        "https://ip-ranges.datadoghq.com/": json.dumps({
            "synthetics": {"prefixes_ipv4": ["3.18.172.189/32"], "prefixes_ipv6": []},
            "webhooks": {"prefixes_ipv4": ["3.210.233.0/24"], "prefixes_ipv6": []},
            "agents": {"prefixes_ipv4": ["9.9.9.9/32"]}}).encode(),
        "https://stripe.com/files/ips/ips_webhooks.txt": "\n".join(
            ["3.18.12.63", "3.130.192.231", "13.235.14.237", "13.235.122.149", "18.211.135.69"]).encode(),
        "https://docs.svix.com/webhook-ips.json": json.dumps(
            {"us": ["44.228.126.217", "2600:1f24:64:8000::/56"], "eu": ["52.215.16.239"]}).encode(),
        "https://ip-ranges.atlassian.com/": json.dumps({"items": [
            {"cidr": "104.192.136.0/21", "product": ["bitbucket"], "direction": ["egress", "ingress"], "region": ["global"]},
            {"cidr": "185.166.140.0/22", "product": ["jira", "confluence"], "direction": ["ingress"]}]}).encode(),
        "https://mask-api.icloud.com/egress-ip-ranges.csv": "\n".join(
            # inside Cloudflare's 104.24.0.0/14: relay (protected) must win
            [f"104.25.{i // 256}.{i % 256}/32,GB,GB-ENG,London," for i in range(0, 10000)]
            + ["172.224.226.0/27,US,US-NY,New York,"]).encode(),
        "https://geoip.starlinkisp.net/feed.csv": "\n".join(
            f"98.97.{i}.0/24,GB,GB-ENG,London," for i in range(0, 120)).encode(),
        "https://check.torproject.org/torbulkexitlist": "\n".join(
            [f"185.220.101.{i}" for i in range(1, 255)] + [f"185.220.100.{i}" for i in range(1, 250)]
            # a Tor exit on AWS: /32 must beat the AWS /16
            + ["3.10.10.10"]).encode(),
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json": json.dumps([
            {"ip_address": "3.20.20.20", "port": 443, "malware": "QakBot", "country": "US"},
            # false positive inside Googlebot: Googlebot must win
            {"ip_address": "66.249.65.5", "port": 443, "malware": "Emotet", "country": "US"},
        ]).encode(),
        "https://codeload.github.com/OpenFilters/internet-scanners/tar.gz/refs/heads/main": openfilters_tar(),
        "whois:whois.radb.net/-i origin AS32934": ("\n\n".join(
            [f"route:          {p}\ndescr:          Facebook, Inc.\norigin:         AS32934\n"
             f"mnt-by:         MAINT-AS32934\nsource:         RADB"
             for p in ["31.13.24.0/21", "31.13.64.0/18", "66.220.144.0/20", "69.63.176.0/20",
                       "69.171.224.0/19", "157.240.0.0/17", "173.252.64.0/18", "179.60.192.0/22",
                       "185.60.216.0/22", "204.15.20.0/22", "57.144.0.0/14", "129.134.0.0/17",
                       "147.75.208.0/20", "102.132.96.0/20", "163.70.128.0/17", "185.89.216.0/22",
                       "31.13.96.0/19", "66.111.48.0/22", "69.171.250.0/24", "157.240.192.0/18"]]
            + ["route6:         2a03:2880::/32\norigin:         AS32934\nmnt-by:         MAINT-AS32934\nsource: RADB",
               # someone else's object listing a different origin: ignored
               "route:          8.8.8.0/24\norigin:         AS15169\nsource:         RADB",
               "% end of reply"])).encode(),
    }


def getter(data=None, fail=()):
    data = data or bodies()

    def get(url, timeout=60):
        if url in fail:
            raise OSError(f"simulated failure for {url}")
        return data[url]
    return get
