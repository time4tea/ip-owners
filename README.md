# ip-owners

A weekly-built [MaxMind DB](https://maxmind.github.io/MaxMind-DB/) (`.mmdb`) that says **who
publishes an IP range and what it's used for**: search crawlers, AI bots, clouds,
CDNs, CI runners, uptime monitors, webhook senders, internet scanners, iCloud
Private Relay, Starlink, Tor exits and known botnet controllers.

It answers questions like "is this really Googlebot?", "is this request from a
cloud server or a person?" and "is this a monitoring check or a scanner?". It's
built only from lists that the organisations themselves (or, where marked,
reputable third parties and community projects) publish.

## Download

Each weekly release has:

| File | What |
|---|---|
| `ip-owners.mmdb` | The database |
| `sources.json` | Every source: URL, terms, status in this build, entry count |
| `SOURCES.md` | The same, readable |
| `CHANGES.md` | What changed since the previous release |
| `SHA256SUMS` | Checksums |

The newest is always at
`https://github.com/time4tea/ip-owners/releases/latest/download/ip-owners.mmdb`.

## Record format

```json
{
  "category": "search-crawler",
  "owner": "google",
  "service": "googlebot",
  "region": "us-east1",
  "country": "GB",
  "city": "London",
  "source": {
    "id": "google-googlebot",
    "name": "Google: Googlebot",
    "url": "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot",
    "license": "Published by the owner for allowlisting/verification; no licence stated",
    "trust": "official"
  },
  "tags": ["malware-c2:feodo-tracker", "search-crawler:google-googlebot"]
}
```

`region`, `country`, `city` and `service` appear only when the source gives them.
`tags` lists every `category:source` that matched the address, including the
ones that lost (see [Priority](#priority)).

### Categories

| Category | Meaning | Examples |
|---|---|---|
| `bogon` | Should never be a public source address | 10/8, 192.168/16, documentation ranges |
| `malware-c2` | Botnet command-and-control server | abuse.ch Feodo Tracker |
| `search-crawler` | Search engine crawlers and fetchers | Googlebot, Bingbot, Applebot |
| `ai-user-fetch` | An AI fetching a page because a person asked | ChatGPT-User, Perplexity-User |
| `ai-crawler` | AI training and AI search crawlers | GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot, CCBot |
| `monitoring` | Uptime and synthetic checks | Pingdom, Better Stack, Datadog, Route 53 health checks |
| `webhook` | SaaS and payment webhook senders | Stripe, GitHub, Atlassian, Svix |
| `ci` | Hosted build runners | AWS CodeBuild, Travis, CircleCI, Bitrise, AppVeyor |
| `scanner` | Internet-wide scanners | Censys, Shodan, Palo Alto Xpanse, Microsoft |
| `tor` | Tor exit nodes | Tor Project |
| `privacy-relay` | Shared egress for real people | iCloud Private Relay |
| `isp` | Consumer ISP with a published geofeed | Starlink |
| `cdn-proxy` | CDN and edge proxies (incl. Cloudflare Workers) | Cloudflare, Fastly, CloudFront |
| `cloud` | General cloud and hosting address space | AWS, Google Cloud, Azure, Oracle, DigitalOcean, Linode |

Use `owner` to treat organisations differently within a category (e.g.
`ai-crawler` from `openai` vs `perplexity`).

### Using it with nginx

With [ngx_http_geoip2_module](https://github.com/leev/ngx_http_geoip2_module):

```nginx
geoip2 /etc/nginx/ip-owners.mmdb {
    auto_reload 60m;                     # pick up a new file without a reload
    $ipo_build    metadata build_epoch;  # when the database was built
    $ipo_category default=none source=$remote_addr category;
    $ipo_owner    default=none source=$remote_addr owner;
    $ipo_service  source=$remote_addr service;
    $ipo_source   source=$remote_addr source id;
}
```

Check [README-nginx.md](README-nginx.md) for more info...


### Using it from Python

```python
import maxminddb
with maxminddb.open_database("ip-owners.mmdb") as db:
    print(db.get("66.249.66.1"))
```

Or `python -m ipowners lookup ip-owners.mmdb 66.249.66.1`.

## Priority

Ranges overlap (a Googlebot /27 sits inside Google's address space; a Tor exit
sits inside AWS), but each address resolves to one record. The winner is
chosen in this order:

1. **Weak sources lose.** GitHub Actions' list is essentially Azure's address
   space, so it only ever appears in `tags` where another source also matches.
2. **Protected claims win.** When an *official* source says "this address is used
   by service X" (crawler, AI, monitoring, webhook, CI, scanner, Tor, privacy
   relay), no third-party or community list can override it, however specific.
   A community list can't relabel part of Googlebot as a scanner.
3. **More specific prefix wins.** So a Tor exit or botnet /32 inside AWS's /16
   shows as `tor` / `malware-c2`, because "this is AWS" is a generic claim.
4. **Trust:** `official` > `third-party` > `community`.
5. **Category order** in the table above.

Trust levels: `official` means an organisation publishing its own addresses
(including geofeeds and the Tor Project's exit list); `third-party` means a
reputable organisation publishing other people's addresses (abuse.ch);
`community` means a volunteer-maintained list with unstated sourcing.

## When a source is down

Every source has a failure policy (in `ipowners/sources.py`):

* If a download fails, or returns something that fails the sanity checks
  (too few entries, more than a 50% drop since the last good copy, not
  parseable, many rows that aren't IP ranges), the **last good copy** is used,
  as long as it's younger than the source's `max_stale_days`.
* After that, the source either **stops** the build (no release this week;
  the previous release stays current) or is **skipped** (released without it,
  and `sources.json` / `CHANGES.md` say so).

| Sources | Stale up to | Then |
|---|---|---|
| Search crawlers | 7 days | stop |
| Clouds, CDNs, OpenAI | 30 days | stop |
| CI, monitoring, webhooks, geofeeds, other AI | 30 days | skip |
| Tor exits | 3 days | skip |
| Feodo Tracker | 7 days | skip |
| OpenFilters scanners (community) | 90 days | skip (also skipped if the upstream repo hasn't changed in a year) |
| Hand-maintained files | n/a | warn when `last_verified` is over 90 days old |

The database's build date is in its metadata (`build_epoch`) and description,
so consumers can alert if their copy is getting old.

## Licensing

The code is MIT licensed. **The data is not relicensed**: each range carries its
source's terms in `source.license`, and `SOURCES.md` lists them all. Most
sources are published by their owners for allowlisting or geolocation with no
licence stated; abuse.ch Feodo Tracker is CC0; OpenFilters is Unlicense.
Lists whose terms forbid redistribution (e.g. Spamhaus DROP, abuse.ch URLhaus
and ThreatFox) are deliberately not included. The data is provided as is,
without warranty.

## Building

```sh
pip install -e '.[test]'
python -m ipowners check            # fetch every source live and report problems
python -m ipowners build            # writes dist/
python -m ipowners build --offline  # rebuild from .cache only
cd tests && python -m pytest
```

The GitHub Actions workflow `build.yml` runs weekly and on demand, keeps the
last good copy of each source in the Actions cache, and publishes a release
tagged with the date.

## Adding a source

* **A published feed:** add a `Source(...)` to `ipowners/sources.py`, reusing a
  parser from `ipowners/parsers.py` if the format matches (Google-style JSON,
  plain list, RFC 8805 geofeed) and choosing a failure policy.
* **A list that only exists on a web page:** add a YAML file to
  `data/static/` (copy an existing one), with the page URL and today's date in
  `last_verified`.

Sources that publish nothing usable (noted for reference): GitLab.com CI
runners, SendGrid/Twilio webhooks, Slack, PayPal (recommends against IP
allowlisting), Google Cloud uptime checks (authenticated API only).
