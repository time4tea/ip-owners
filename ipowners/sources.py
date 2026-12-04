"""Upstream feed definitions.

Failure policy presets (see fetch.py):
  CRITICAL  stale up to 7 days, then stop   - lists people use to exempt traffic
  CORE      stale up to 30 days, then stop  - large, slow-moving, widely relied on
  OPTIONAL  stale up to 30 days, then skip
  FAST      stale up to 3-7 days, then skip - lists that churn daily

verified=False marks URLs/formats taken from documentation or memory but not
yet fetched live. Run `python -m ipowners check` before the first release.
"""
from __future__ import annotations

from . import parsers as p
from .model import Source

CRITICAL = dict(max_stale_days=7, then="stop")
CORE = dict(max_stale_days=30, then="stop")
OPTIONAL = dict(max_stale_days=30, then="skip")

PUBLISHED_FOR_ALLOWLISTING = "Published by the owner for allowlisting/verification; no licence stated"
PUBLISHED_GEOFEED = "Self-published RFC 8805 geofeed; no licence stated (published for public consumption)"

GOOGLE = "https://developers.google.com/static/search/apis/ipranges/"


def feeds() -> list[Source]:
    return [
        # --- search crawlers ------------------------------------------------
        Source("google-googlebot", "Google: Googlebot", [GOOGLE + "googlebot.json"],
               p.google_style, "search-crawler", "google", PUBLISHED_FOR_ALLOWLISTING,
               service="googlebot", min_entries=20, **CRITICAL,
               homepage="https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot"),
        Source("google-special-crawlers", "Google: special-case crawlers", [GOOGLE + "special-crawlers.json"],
               p.google_style, "search-crawler", "google", PUBLISHED_FOR_ALLOWLISTING,
               service="special-crawlers", **CRITICAL),
        Source("google-user-triggered-fetchers", "Google: user-triggered fetchers",
               [GOOGLE + "user-triggered-fetchers.json"],
               p.google_style, "search-crawler", "google", PUBLISHED_FOR_ALLOWLISTING,
               service="user-triggered-fetchers", **CRITICAL),
        Source("bing-bingbot", "Microsoft: Bingbot", ["https://www.bing.com/toolbox/bingbot.json"],
               p.google_style, "search-crawler", "microsoft", PUBLISHED_FOR_ALLOWLISTING,
               service="bingbot", min_entries=5, **CRITICAL),
        Source("apple-applebot", "Apple: Applebot", ["https://search.developer.apple.com/applebot.json"],
               p.google_style, "search-crawler", "apple", PUBLISHED_FOR_ALLOWLISTING,
               service="applebot", **CRITICAL),

        # --- social network crawlers ------------------------------------------
        # Meta no longer documents its crawler addresses (its page just says to
        # email webmasters@meta.com), so this uses the route objects registered
        # for Meta's network, AS32934. It covers all of Meta's address space;
        # in practice the only traffic it sends to websites is its crawlers
        # (facebookexternalhit link previews, meta-externalagent AI training,
        # meta-externalfetcher, meta-webindexer, meta-externalads).
        Source("meta-as32934", "Meta network (AS32934 route objects in RADb)",
               ["whois:whois.radb.net/-i origin AS32934"],
               p.irr_routes(32934, maintainers=[
                   "MAINT-AS32934", "facebook-neteng", "fb-neteng", "meta-mnt", "facebook-ene",
               ]), "social-crawler", "meta",
               "Internet Routing Registry route objects, via RADb whois; no licence stated",
               trust="official", service="meta-crawlers", min_entries=20,
               homepage="https://developers.facebook.com/docs/sharing/webmasters/web-crawlers",
               notes="Route objects are registry data, not a crawler list: set maintainers= in "
                     "irr_routes() to only trust objects Meta maintains itself.",
               verified=True, **OPTIONAL),

        # --- AI crawlers and AI user fetchers --------------------------------
        Source("openai-gptbot", "OpenAI: GPTBot", ["https://openai.com/gptbot.json"],
               p.google_style, "ai-crawler", "openai", PUBLISHED_FOR_ALLOWLISTING,
               service="gptbot", **CORE),
        Source("openai-searchbot", "OpenAI: OAI-SearchBot", ["https://openai.com/searchbot.json"],
               p.google_style, "ai-crawler", "openai", PUBLISHED_FOR_ALLOWLISTING,
               service="oai-searchbot", **CORE),
        Source("openai-chatgpt-user", "OpenAI: ChatGPT-User", ["https://openai.com/chatgpt-user.json"],
               p.google_style, "ai-user-fetch", "openai", PUBLISHED_FOR_ALLOWLISTING,
               service="chatgpt-user", **CORE),
        Source("anthropic-bots", "Anthropic: ClaudeBot, Claude-SearchBot, Claude-User",
               ["https://claude.com/crawling/bots.json"],
               p.json_any, "ai-crawler", "anthropic", PUBLISHED_FOR_ALLOWLISTING,
               service="claude-bots",
               homepage="https://support.claude.com/en/articles/8896518",
               notes="One list for all three bots; tell them apart by user agent.",
               verified=True, **OPTIONAL),
        Source("perplexity-bot", "Perplexity: PerplexityBot", ["https://www.perplexity.com/perplexitybot.json"],
               p.google_style, "ai-crawler", "perplexity", PUBLISHED_FOR_ALLOWLISTING,
               service="perplexitybot", verified=True, **OPTIONAL),
        Source("perplexity-user", "Perplexity: Perplexity-User", ["https://www.perplexity.com/perplexity-user.json"],
               p.google_style, "ai-user-fetch", "perplexity", PUBLISHED_FOR_ALLOWLISTING,
               service="perplexity-user", verified=True, **OPTIONAL),
        Source("commoncrawl-ccbot", "Common Crawl: CCBot", ["https://index.commoncrawl.org/ccbot.json"],
               p.google_style, "ai-crawler", "commoncrawl", PUBLISHED_FOR_ALLOWLISTING,
               service="ccbot", verified=True, **OPTIONAL),

        # --- CDNs / proxies ---------------------------------------------------
        Source("cloudflare", "Cloudflare",
               ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"],
               p.plain_list, "cdn-proxy", "cloudflare", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://www.cloudflare.com/ips/", min_entries=10, **CORE),
        Source("fastly", "Fastly", ["https://api.fastly.com/public-ip-list"],
               p.fastly, "cdn-proxy", "fastly", PUBLISHED_FOR_ALLOWLISTING, **CORE),

        # --- clouds -----------------------------------------------------------
        Source("aws", "Amazon Web Services", ["https://ip-ranges.amazonaws.com/ip-ranges.json"],
               p.aws, "cloud", "amazon", PUBLISHED_FOR_ALLOWLISTING, min_entries=1000,
               homepage="https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html", **CORE),
        Source("google-cloud", "Google Cloud", ["https://www.gstatic.com/ipranges/cloud.json"],
               p.google_style, "cloud", "google", PUBLISHED_FOR_ALLOWLISTING,
               service="google-cloud", min_entries=100, **CORE),
        Source("azure", "Microsoft Azure (Service Tags)", [p.AZURE_DOWNLOAD_PAGE],
               p.azure, "cloud", "microsoft", PUBLISHED_FOR_ALLOWLISTING,
               fetch=p.azure_fetch, min_entries=1000,
               notes="Weekly file with a dated URL, found by scraping the download page.",
               **OPTIONAL),
        Source("oracle-cloud", "Oracle Cloud", ["https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"],
               p.oracle, "cloud", "oracle", PUBLISHED_FOR_ALLOWLISTING, service="oci",
               min_entries=50, **CORE),
        Source("digitalocean", "DigitalOcean (geofeed)", ["https://www.digitalocean.com/geo/google.csv"],
               p.geofeed, "cloud", "digitalocean", PUBLISHED_GEOFEED, min_entries=100, **OPTIONAL),
        Source("linode", "Akamai Linode (geofeed)", ["https://geoip.linode.com/"],
               p.geofeed, "cloud", "linode", PUBLISHED_GEOFEED, verified=True, **OPTIONAL),

        # --- CI -----------------------------------------------------------------
        Source("github-actions", "GitHub Actions hosted runners", ["https://api.github.com/meta"],
               p.github_meta(["actions", "actions_macos"]), "ci", "github", PUBLISHED_FOR_ALLOWLISTING,
               weak=True, min_entries=100,
               homepage="https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-githubs-ip-addresses",
               notes="Mostly Azure address space; marked weak so it only appears in tags where Azure also matches.",
               **OPTIONAL),
        Source("circleci", "CircleCI (IP ranges feature)", ["dns:all.knownips.circleci.com"],
               p.plain_list, "ci", "circleci", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://circleci.com/docs/guides/security/ip-ranges/",
               notes="Covers only jobs that opt in to the IP ranges feature.", **OPTIONAL),
        Source("travis-ci", "Travis CI", ["dns:nat.travisci.net"],
               p.plain_list, "ci", "travis-ci", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://docs.travis-ci.com/user/ip-addresses", **OPTIONAL),
        Source("appveyor", "AppVeyor", ["https://www.appveyor.com/ips.json"],
               p.json_any, "ci", "appveyor", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://www.appveyor.com/docs/build-environment", verified=True, **OPTIONAL),

        # --- monitoring -----------------------------------------------------------
        Source("pingdom", "Pingdom probes",
               ["https://my.pingdom.com/probes/ipv4", "https://my.pingdom.com/probes/ipv6"],
               p.plain_list, "monitoring", "pingdom", PUBLISHED_FOR_ALLOWLISTING, min_entries=20,
               homepage="https://documentation.solarwinds.com/en/success_center/pingdom/content/topics/pingdom-probe-servers-ip-addresses.htm",
               **OPTIONAL),
        Source("betterstack", "Better Stack Uptime", ["https://incidents.betterstack.com/ips.txt"],
               p.plain_list, "monitoring", "betterstack", PUBLISHED_FOR_ALLOWLISTING, min_entries=10,
               homepage="https://betterstack.com/docs/uptime/frequently-asked-questions", **OPTIONAL),
        Source("ohdear", "Oh Dear", ["https://ohdear.app/used-ips"],
               p.plain_list, "monitoring", "ohdear", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://ohdear.app/docs/faq/what-ips-does-oh-dear-monitor-from", **OPTIONAL),
        Source("statuscake", "StatusCake uptime locations",
               ["https://app.statuscake.com/Workfloor/Locations.php?format=json"],
               p.json_any, "monitoring", "statuscake", PUBLISHED_FOR_ALLOWLISTING, min_entries=20,
               homepage="https://www.statuscake.com/kb/?p=37", verified=True, **OPTIONAL),
        Source("uptimerobot", "UptimeRobot",
               ["https://uptimerobot.com/inc/files/ips/IPv4andIPv6.txt"],
               p.plain_list, "monitoring", "uptimerobot", PUBLISHED_FOR_ALLOWLISTING, min_entries=10,
               homepage="https://uptimerobot.com/help/locations/", verified=True, **OPTIONAL),
        Source("datadog", "Datadog (Synthetics and webhooks)", ["https://ip-ranges.datadoghq.com/"],
               p.datadog, "monitoring", "datadog", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://docs.datadoghq.com/api/latest/ip-ranges/", **OPTIONAL),

        # --- webhooks ---------------------------------------------------------------
        Source("github-hooks", "GitHub webhooks", ["https://api.github.com/meta"],
               p.github_meta(["hooks"]), "webhook", "github", PUBLISHED_FOR_ALLOWLISTING, **OPTIONAL),
        Source("stripe-webhooks", "Stripe webhooks", ["https://stripe.com/files/ips/ips_webhooks.txt"],
               p.plain_list, "webhook", "stripe", PUBLISHED_FOR_ALLOWLISTING, service="webhooks",
               homepage="https://docs.stripe.com/ips", min_entries=5, **OPTIONAL),
        Source("svix", "Svix webhook delivery", ["https://docs.svix.com/webhook-ips.json"],
               p.json_any, "webhook", "svix", PUBLISHED_FOR_ALLOWLISTING, service="webhooks",
               homepage="https://docs.svix.com/receiving/source-ips", **OPTIONAL),
        Source("atlassian", "Atlassian cloud (egress)", ["https://ip-ranges.atlassian.com/"],
               p.atlassian, "webhook", "atlassian", PUBLISHED_FOR_ALLOWLISTING,
               homepage="https://support.atlassian.com/organization-administration/docs/ip-addresses-and-domains-for-atlassian-cloud-products/",
               **OPTIONAL),

        # --- people behind shared addresses ----------------------------------------
        Source("icloud-private-relay", "Apple iCloud Private Relay egress",
               ["https://mask-api.icloud.com/egress-ip-ranges.csv"],
               p.geofeed, "privacy-relay", "apple", PUBLISHED_GEOFEED, service="icloud-private-relay",
               homepage="https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/",
               min_entries=10000, **OPTIONAL),
        Source("starlink", "Starlink (geofeed)", ["https://geoip.starlinkisp.net/feed.csv"],
               p.geofeed, "isp", "starlink", PUBLISHED_GEOFEED, min_entries=100, **OPTIONAL),
        Source("tor-exits", "Tor Project bulk exit list", ["https://check.torproject.org/torbulkexitlist"],
               p.plain_list, "tor", "tor", "Published by the Tor Project for exit detection",
               service="exit", min_entries=500, max_stale_days=3, then="skip"),

        # --- third-party / community -------------------------------------------------
        Source("feodo-tracker", "abuse.ch Feodo Tracker botnet C2",
               ["https://feodotracker.abuse.ch/downloads/ipblocklist.json"],
               p.feodo, "malware-c2", "unknown", "CC0 (abuse.ch)", trust="third-party",
               homepage="https://feodotracker.abuse.ch/blocklist/", min_entries=0,
               max_shrink=None, max_stale_days=7, then="skip"),
        Source("openfilters-scanners", "OpenFilters internet-scanners",
               ["https://codeload.github.com/OpenFilters/internet-scanners/tar.gz/refs/heads/main"],
               p.openfilters, "scanner", "unknown", "Unlicense (public domain)", trust="community",
               homepage="https://github.com/OpenFilters/internet-scanners",
               upstream_age_days=p.tarball_age_days, max_upstream_age_days=365,
               min_entries=100, max_stale_days=90, then="skip", verified=False),
    ]
