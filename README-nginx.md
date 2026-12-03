# Rate limiting and blocking with nginx
 
This guide shows how to use `ip-owners.mmdb` in nginx to:
 
* exempt real search crawlers, monitors and webhooks from rate limits,
* rate-limit AI crawlers, cloud servers and CI runners,
* stop scrapers that rotate through many cloud IPs, by limiting the whole
  provider as well as each address,
* block scanners and botnet servers, and
* reject requests that claim to be Googlebot (or another crawler) but come
  from someone else's network.
Every snippet here has been tested with nginx 1.24 and the geoip2 module.
 
## 1. Install the geoip2 module
 
You need [ngx_http_geoip2_module](https://github.com/leev/ngx_http_geoip2_module):
 
| Platform | Package |
|---|---|
| Debian / Ubuntu | `apt install libnginx-mod-http-geoip2` |
| Alpine | `apk add nginx-mod-http-geoip2` |
| Official nginx Docker image | build the module, or base on a distro image that packages it |
 
If it's packaged as a dynamic module, load it at the top of `nginx.conf`
(Debian and Ubuntu do this for you):
 
```nginx
load_module modules/ngx_http_geoip2_module.so;
```
 
## 2. Get the database
 
```sh
cd /etc/nginx
base=https://github.com/time4tea/ip-owners/releases/latest/download
curl -fsSLO "$base/ip-owners.mmdb" -O "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
```
 
To keep it up to date, see [Updating](#8-updating).
 
## 3. Look up every request
 
Put this in the `http {}` block, for example in `/etc/nginx/conf.d/ip-owners.conf`:
 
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
 
Addresses that aren't in the database get `category` and `owner` of `none`.
Most of your real visitors will be `none`. Don't write `default=""`: the
module takes that literally and sets the variable to two quote characters.
 
The categories are listed in the [README](../README.md#categories).
 
Don't forget that you can combine this with the MaxMind mmdb files of country, and ASN
so that you can find out ASN, country, as well as the ip owner / designation.

```nginx
  geoip2 /etc/GeoLite2-Country.mmdb {
          $geoip2_metadata_country_build metadata build_epoch;
          $geoip2_data_country_code default=Unknown source=$remote_addr country iso_code;
          $geoip2_data_continent_code default=XX    source=$remote_addr continent code;
  }

  geoip2 /etc/GeoLite2-ASN.mmdb {
      $geoip2_asn     default=0 source=$remote_addr autonomous_system_number;
      $geoip2_asn_org default=""  source=$remote_addr autonomous_system_organization;
  }
```

## 4. Decide a policy for each category
 
One `map` turns category and owner into one of four policies:
 
| Policy | Meaning |
|---|---|
| `allow` | no limits |
| `limit` | rate-limited per IP address |
| `strict` | rate-limited per IP address **and** per owner (all of AWS shares one allowance) |
| `block` | refused |
 
```nginx
map "$ipo_category:$ipo_owner" $ipo_policy {
    default                  allow;   # not in the database: ordinary visitors
 
    ~^search-crawler:        allow;
    ~^ai-user-fetch:         allow;   # a person asked an AI to read the page
    ~^monitoring:            allow;   # possibly your own uptime checks
    ~^webhook:               allow;
    ~^privacy-relay:         allow;   # real people on iCloud Private Relay
    ~^isp:                   allow;   # real people on Starlink
    ~^bogon:                 allow;   # see "Behind a proxy or CDN" below
 
    ~^ai-crawler:            limit;
    ~^tor:                   limit;
    ~^cdn-proxy:             limit;   # includes Cloudflare Workers
 
    ~^cloud:                 strict;
    ~^ci:                    strict;
 
    ~^scanner:               block;
    ~^malware-c2:            block;
 
    # Per-owner exceptions. Exact strings are checked before any regex,
    # so these win over the category lines above.
    "ai-crawler:commoncrawl" allow;
    "ai-crawler:openai"      ablock;
}
```
 
You can adjust any line; the policies are only suggestions. Two things to
know about this map:
 
* **Exact strings beat regexes.** nginx checks every exact-string key first,
  then the regexes in order. That's why the per-owner lines win, wherever
  they appear.
* **Monitoring is allowed for a reason.** Rate-limiting your own uptime checks
  only gets you false "site down" alerts.
## 5. Rate limits
 
Each zone needs its own key variable. A request whose key is empty isn't
counted by that zone, so these maps make sure each zone only sees the
policy it's for:
 
```nginx
map $ipo_policy $ipo_limit_key      { default ""; limit  $binary_remote_addr; }
map $ipo_policy $ipo_strict_ip_key  { default ""; strict $binary_remote_addr; }
map $ipo_policy $ipo_strict_org_key { default ""; strict $ipo_owner; }
 
limit_req_zone $ipo_limit_key      zone=ipo_limit:10m      rate=2r/s;
limit_req_zone $ipo_strict_ip_key  zone=ipo_strict_ip:10m  rate=30r/m;
limit_req_zone $ipo_strict_org_key zone=ipo_strict_org:1m  rate=10r/s;
 
limit_req_status 429;
```
 
Then, in the `server {}` block:
 
```nginx
limit_req zone=ipo_limit      burst=10 nodelay;
limit_req zone=ipo_strict_ip  burst=5  nodelay;
limit_req zone=ipo_strict_org burst=20 nodelay;
```
 
What this gives you:
 
* An AI crawler address gets 2 requests per second, plus a burst of 10.
* A single cloud or CI address gets 30 requests a minute, plus a burst of 5.
* **All addresses of one cloud provider share 10 requests per second.** That's
  what stops a scraper spreading its requests across hundreds of AWS
  addresses: each address stays under its own limit, but together they hit
  the per-owner cap.
* `allow` traffic and ordinary visitors never touch any of these zones.
Pick rates to suit your site. If you also have a page-level limit for
everyone, you can keep it alongside these.
 
**Inheritance gotcha:** `limit_req` lines in a `location` replace the ones
from `server`; they don't add to them. If a location has its own `limit_req`,
repeat all three of these lines there.
 
**`return` isn't rate-limited.** nginx runs `return` before rate limiting,
so a location that only does `return 200 ...` is never limited. Locations
that serve files or `proxy_pass` are.
 
## 6. Blocking
 
In the `server {}` block:
 
```nginx
if ($ipo_policy = block) {
    return 403 "Forbidden\n";
}
```
 
A `403` with a short body is usually better than nginx's `444` (closing the
connection without a reply). Scrapers tend to treat a dropped connection as
a network fault and retry, often from another IP, whereas a `403` is a clear
"no". If you'd rather spend nothing on scanners and botnets, use `return 444;`
for those categories only.
 
## 7. Catch fake crawlers
 
Anyone can put "Googlebot" in their user agent. With the database you can
check the claim against the address it came from:
 
```nginx
map $http_user_agent $ipo_ua_claims {
    default                               "";
    ~*googlebot|google-inspectiontool     google;
    ~*bingbot|bingpreview                 microsoft;
    ~*applebot                            apple;
    ~*gptbot|oai-searchbot|chatgpt-user   openai;
    ~*perplexitybot|perplexity-user       perplexity;
}
 
# 1 when the user agent claims an owner and the address belongs to someone else
map "$ipo_ua_claims:$ipo_owner" $ipo_fake_bot {
    default              0;
    "~^([a-z]+):(?!\1$)" 1;
}
```
 
```nginx
# server {}
if ($ipo_fake_bot) {
    return 403 "Forbidden\n";
}
```
 
For example, `Googlebot/2.1` from an AWS address is refused, while the
same user agent from Google's published crawler ranges is let through.
 
The value on the right of each user-agent line must match the `owner` the
database uses. Look an address up (`python -m ipowners lookup`) to check an
owner name before you add a crawler.
 
## 8. Updating
 
New releases come out weekly. Fetch the new file, check it, and swap it in
atomically:
 
```sh
#!/bin/sh
set -e
cd /etc/nginx
base=https://github.com/<owner>/<repo>/releases/latest/download
tmp=$(mktemp -d)
curl -fsSL -o "$tmp/ip-owners.mmdb" "$base/ip-owners.mmdb"
curl -fsSL -o "$tmp/SHA256SUMS"     "$base/SHA256SUMS"
(cd "$tmp" && sha256sum --check --ignore-missing SHA256SUMS)
mv "$tmp/ip-owners.mmdb" /etc/nginx/ip-owners.mmdb.new
mv /etc/nginx/ip-owners.mmdb.new /etc/nginx/ip-owners.mmdb   # atomic rename
rm -rf "$tmp"
```
 
With `auto_reload 60m` in the `geoip2` block, nginx picks up the new file
within the hour. Without it, run `nginx -s reload` after the swap. The
final `mv` must be a rename within the same filesystem, so nginx never sees a
half-written file.
 
**In Docker,** either build the file into the image (it's then only as fresh
as your last image build), or mount a *directory* containing it read-only and
update it from the host. Mount the directory, not the file: a single-file
mount keeps pointing at the old file after the rename.
 
**Know when it's stale.** `$ipo_build` holds the build time as a Unix
timestamp. Log it (see below) and have your log system alert if it's more
than about two weeks old.
 
## 9. Logging
 
Add the lookup to your access log so you can see what the database thinks of
each request, and tune the policies from real traffic:
 
```nginx
log_format ipo '$remote_addr [$time_local] "$request" $status '
               'cat=$ipo_category owner=$ipo_owner svc=$ipo_service '
               'src=$ipo_source policy=$ipo_policy fake=$ipo_fake_bot '
               'rl=$limit_req_status db=$ipo_build "$http_user_agent"';
access_log /var/log/nginx/access.log ipo;
```
 
`$limit_req_status` (nginx 1.17.6 and later) records what the limiter did:
`PASSED`, `DELAYED`, `REJECTED`, or the `_DRY_RUN` variants.

An example of a real log line - this was using JSON log format, but hey:

```json
{ "source": "nginx", "metadata.service": "nginx-tls", "metadata.name": "Incoming", "time": 1796325388.136, "resp_body_size": 12420, "host": "example.org", "address": "66.249.67.32", "request_length": 489, "event.method": "GET", "event.uri": "/tiles/data/v4/14/8213/5395.pbf", "event.status": 200, "resp_time": 0.010, "ua": "10.50.0.1:8080", "us": "200", "ut": "0.010", "ul": "12420", "cs": "", "referrer": "https://example.org/index.html", "country_iso": "US", "continent": "NA", "geo_class": "none", "rl_status": "", "asn": "15169", "asn_org": "Google LLC", "ipcat": "search-crawler", "ipowner": "google", "ipsvc": "googlebot", "ipsrc": "google-googlebot", "user_agent": "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.8127.88 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "cf_worker": "" }
```
 
## 10. Roll it out safely
 
1. **Start with dry run.** Add `limit_req_dry_run on;` to the `http` block.
   nginx then logs what it *would* have limited (`rl=REJECTED_DRY_RUN`)
   without limiting anything. Leave it for a day, check who would have been
   caught, and adjust the rates and policies.
2. **Block last.** Change `block` to `limit` in the policy map until you've
   seen in your logs which addresses it would catch.
3. **Turn it on** by removing `limit_req_dry_run`, then watch the 429s and 403s.
### Testing from your own machine
 
You can't easily send requests from a Googlebot address, but on a **test
server** you can let a header stand in for the client address:
 
```nginx
# TEST ONLY - never on a public server: anyone could pick their address
set_real_ip_from 127.0.0.1;
real_ip_header   X-Test-IP;
 
location = /whoami {
    default_type text/plain;
    return 200 "$remote_addr cat=$ipo_category owner=$ipo_owner svc=$ipo_service policy=$ipo_policy fake=$ipo_fake_bot\n";
}
```
 
```sh
curl -H 'X-Test-IP: 66.249.66.1' localhost/whoami
curl -H 'X-Test-IP: 3.5.0.1' -A 'Googlebot/2.1' localhost/   # fake Googlebot -> 403
for i in $(seq 20); do curl -s -o /dev/null -w '%{http_code} ' -H 'X-Test-IP: 3.5.0.1' localhost/; done
```
 
## Behind a proxy or CDN
 
The database looks up `$remote_addr`. If nginx sits behind a load balancer,
another proxy or a CDN, `$remote_addr` is that proxy's address unless you
configure the
[realip module](https://nginx.org/en/docs/http/ngx_http_realip_module.html)
to take the real client address from a header:
 
```nginx
set_real_ip_from 10.0.0.0/8;          # your load balancer's addresses
real_ip_header   X-Forwarded-For;
real_ip_recursive on;
```
 
Get this wrong and every request looks like it comes from the proxy:
 
* **Behind a load balancer** on a private network, every request is
  `category=bogon`. That's why the policy map above allows `bogon`. Seeing
  lots of bogon traffic in your logs means realip isn't set up.
* **Behind Cloudflare**, every request is `category=cdn-proxy` and gets
  rate-limited together. Use Cloudflare's published ranges in
  `set_real_ip_from`, with `real_ip_header CF-Connecting-IP;`.
## Full example
 
```nginx
# http {}
geoip2 /etc/nginx/ip-owners.mmdb {
    auto_reload 60m;
    $ipo_build    metadata build_epoch;
    $ipo_category default=none source=$remote_addr category;
    $ipo_owner    default=none source=$remote_addr owner;
    $ipo_service  source=$remote_addr service;
    $ipo_source   source=$remote_addr source id;
}
 
map "$ipo_category:$ipo_owner" $ipo_policy {
    default            allow;
    ~^ai-crawler:      limit;
    ~^tor:             limit;
    ~^cdn-proxy:       limit;
    ~^cloud:           strict;
    ~^ci:              strict;
    ~^scanner:         block;
    ~^malware-c2:      block;
}
 
map $http_user_agent $ipo_ua_claims {
    default                               "";
    ~*googlebot|google-inspectiontool     google;
    ~*bingbot|bingpreview                 microsoft;
    ~*applebot                            apple;
    ~*gptbot|oai-searchbot|chatgpt-user   openai;
    ~*perplexitybot|perplexity-user       perplexity;
}
map "$ipo_ua_claims:$ipo_owner" $ipo_fake_bot {
    default              0;
    "~^([a-z]+):(?!\1$)" 1;
}
 
map $ipo_policy $ipo_limit_key      { default ""; limit  $binary_remote_addr; }
map $ipo_policy $ipo_strict_ip_key  { default ""; strict $binary_remote_addr; }
map $ipo_policy $ipo_strict_org_key { default ""; strict $ipo_owner; }
 
limit_req_zone $ipo_limit_key      zone=ipo_limit:10m      rate=2r/s;
limit_req_zone $ipo_strict_ip_key  zone=ipo_strict_ip:10m  rate=30r/m;
limit_req_zone $ipo_strict_org_key zone=ipo_strict_org:1m  rate=10r/s;
limit_req_status 429;
 
server {
    listen 443 ssl;
    server_name example.org;
 
    if ($ipo_fake_bot)        { return 403 "Forbidden\n"; }
    if ($ipo_policy = block)  { return 403 "Forbidden\n"; }
 
    limit_req zone=ipo_limit      burst=10 nodelay;
    limit_req zone=ipo_strict_ip  burst=5  nodelay;
    limit_req zone=ipo_strict_org burst=20 nodelay;
 
    location / {
        proxy_pass http://app;
    }
}
```
 
