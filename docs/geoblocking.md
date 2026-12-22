---
title: "Block countries and ASNs in Caddy"
description: "Block or allow traffic by country, and block networks by ASN, in Caddy with caddy-waf and MaxMind GeoLite2 databases."
---

# Block countries and ASNs in Caddy

The middleware can block or whitelist requests by country (using a MaxMind GeoLite2 Country MMDB) and block requests by Autonomous System Number (using a MaxMind GeoLite2 ASN MMDB). Implementation: [`geoip.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/geoip.go).

## Quick start: block countries and ASNs in Caddy

```caddyfile
example.com {
    route {
        waf {
            rule_file       /etc/caddy/rules.json

            # Block these countries (ISO 3166-1 alpha-2 codes).
            block_countries /etc/caddy/GeoLite2-Country.mmdb RU CN KP

            # Block these networks by autonomous system number (no "AS" prefix).
            block_asns      /etc/caddy/GeoLite2-ASN.mmdb 64496 64511
        }

        reverse_proxy localhost:8080
    }
}
```

Download the free GeoLite2 Country and ASN databases from [MaxMind](https://www.maxmind.com/) (an account is required) and keep them updated. A request from a listed country or network gets `403 Forbidden`. To allow only some countries instead, use `whitelist_countries` (below). If a lookup fails the request is blocked, unless `geoip_fail_open` is set.

## Caddyfile directives

```caddyfile
waf {
    # Block requests from these ISO country codes
    block_countries     /path/to/GeoLite2-Country.mmdb  RU CN KP

    # Allow only requests from these ISO country codes
    whitelist_countries /path/to/GeoLite2-Country.mmdb  US

    # Block requests originating from these ASNs
    block_asns          /path/to/GeoLite2-ASN.mmdb      12345 67890
}
```

| Directive | First argument | Trailing arguments | Effect |
|---|---|---|---|
| `block_countries` | Path to a GeoLite2 Country MMDB | One or more ISO country codes (uppercased internally) | Block when the source country is in the list. |
| `whitelist_countries` | Path to a GeoLite2 Country MMDB | One or more ISO country codes | Allow only when the source country is in the list. |
| `block_asns` | Path to a GeoLite2 ASN MMDB | One or more decimal ASN numbers (no leading `AS`) | Block when the source IP belongs to one of the listed ASNs. |

If the configured MMDB file does not exist, the corresponding feature is **disabled with a WARN log** at startup; it does not prevent the WAF from starting.

## Source IP selection

GeoIP and ASN lookups use the **resolved client IP** under the `trusted_proxies`
trust boundary: the connection peer by default, or the forwarded client when the
peer is a configured trusted proxy. Behind a CDN you must set
[`trusted_proxies`](/client-ip) (and optionally `client_ip_header`) or these
checks will judge the proxy's address rather than the client's. See
[Client IP & trusted proxies](/client-ip) for the full model and a Cloudflare
example.

> [!TIP]
> **Private and unresolvable addresses.** `whitelist_countries` blocks anything it
> cannot geolocate, which includes every address on your LAN — so enabling it can
> lock you out of your own service from inside the network. Use
> [`whitelist_ip private_ranges`](configuration.md#ip-whitelist) to exempt those
> addresses from geolocation while keeping the rule engine and rate limiter
> applied to them. `geoip_fail_open` also unblocks them, but it unblocks every
> unresolvable public address as well.

## Evaluation order in Phase 1

```
IP blacklist           ──┐
DNS blacklist            │
Rate limit               │  same Phase 1, in this order
Country whitelist        │
ASN block                │
Country blacklist      ──┘
```

A consequence: when both `block_countries` and `whitelist_countries` are configured **and the same ISO code appears on both**, the whitelist check (which runs first and **allows** the request) wins.

## Lookup-error handling (`geoip_fail_open`)

`Middleware.GeoIPFailOpen` (JSON-only field, see [configuration.md](configuration.md#json-only-fields)):

| `geoip_fail_open` | Behaviour on `geoIP.Lookup` error |
|---|---|
| `false` (default) | Block the request with `403`, log `Failed to check country …` at ERROR level. |
| `true` | Log a WARN message and allow the request to proceed. |

This applies to both the country whitelist/blacklist check and the ASN check. It is the circuit-breaker primitive that prevents a corrupted or unreachable MMDB from taking the entire site offline.

## Caching

The country of each client address is cached, so a returning client is not
looked up in the MMDB again. The cache holds at most `geoip_cache_size`
addresses (default `65536`); when it is full and a new address arrives, it is
emptied and fills again. Its memory is therefore bounded however many distinct
addresses reach the server. Measured on Go 1.27 (arm64), a full cache at the
default size holds about 6 MiB of heap for IPv6 addresses. ASN lookups are not
cached.

```caddyfile
waf {
    geoip_cache_size 131072
}
```

`GeoIPHandler` also exposes `WithGeoIPLookupFallbackBehavior(behavior)`, which controls what to do on lookup error inside `IsCountryInList` (independent of `geoip_fail_open`):

| `behavior` | Effect on lookup failure inside `IsCountryInList` |
|---|---|
| `""` (default) | Return the underlying error to the caller. |
| `"none"` | Return the underlying error to the caller. |
| `"default"` | Treat the IP as **not** in the list and return `(false, nil)`. |
| any ISO country code (e.g. `"US"`) | Pretend the lookup returned that country. If the country is in the configured list, the request is treated as a match. |

The fallback behaviour is set programmatically only; no Caddyfile or JSON tag exposes it at the time of writing. It is wired in `Provision` (see [`caddywaf.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/caddywaf.go)).

## Counters

| Metric | Source |
|---|---|
| `geoip_blocked` | Incremented every time the country whitelist or country blacklist blocks a request (`incrementGeoIPRequestsMetric(true)`). |

ASN blocks reuse the same counter via the same helper.

## Examples

### Hard block for sanctioned regions

```caddyfile
waf {
    rule_file rules.json
    block_countries GeoLite2-Country.mmdb RU CN KP IR
}
```

### Whitelist single country (e.g. internal-only application)

```caddyfile
waf {
    rule_file rules.json
    whitelist_countries GeoLite2-Country.mmdb DE
}
```

### Block known abusive ASNs

```caddyfile
waf {
    rule_file rules.json
    block_asns GeoLite2-ASN.mmdb 14618 16509 13335
}
```

### Combined

```caddyfile
waf {
    rule_file rules.json

    # Allow EU traffic only…
    whitelist_countries GeoLite2-Country.mmdb DE FR IT ES NL

    # …but explicitly block these ASNs even from allowed countries
    block_asns GeoLite2-ASN.mmdb 13335 14061
}
```

## Obtaining the MMDB files

MaxMind requires a (free) account to download GeoLite2 databases. After registration:

```bash
# Country
curl -L \
  "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country&license_key=YOUR_KEY&suffix=tar.gz" \
  -o GeoLite2-Country.tar.gz
tar -xzf GeoLite2-Country.tar.gz --strip-components=1 --wildcards '*.mmdb'

# ASN
curl -L \
  "https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-ASN&license_key=YOUR_KEY&suffix=tar.gz" \
  -o GeoLite2-ASN.tar.gz
tar -xzf GeoLite2-ASN.tar.gz --strip-components=1 --wildcards '*.mmdb'
```

The legacy `https://git.io/GeoLite2-Country.mmdb` redirect referenced by [`install.sh`](https://github.com/fabriziosalmi/caddy-waf/blob/main/install.sh) and the Dockerfile pulls a community-mirrored copy and may be out of date.
