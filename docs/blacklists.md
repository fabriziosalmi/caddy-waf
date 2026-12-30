---
title: "Block IPs and domains in Caddy"
description: "Block IP addresses, CIDR ranges and hostnames in Caddy with caddy-waf blacklist files, exempt trusted IPs, and reload the lists without a restart."
---

# Block IPs and domains in Caddy

The middleware loads two blacklists at startup and on demand: an IP blacklist and a DNS blacklist. Both are plain-text files. Their loaders live in [`blacklist.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/blacklist.go) (`LoadIPBlacklistFromFile`, `LoadDNSBlacklistFromFile`).

## Quick start: block and allow IPs in Caddy

```caddyfile
example.com {
    route {
        waf {
            rule_file          /etc/caddy/rules.json
            ip_blacklist_file  /etc/caddy/ip_blacklist.txt
            dns_blacklist_file /etc/caddy/dns_blacklist.txt

            # Never judge these clients by their address: private ranges and one office IP.
            whitelist_ip       private_ranges 203.0.113.4
        }

        reverse_proxy localhost:8080
    }
}
```

One IP address, CIDR range or hostname per line in each file (formats below). A listed client IP or `Host` gets `403 Forbidden` before any rule runs. `whitelist_ip` exempts an address from the IP-based checks only: a whitelisted client asking for a blacklisted host is still blocked. The files are reloaded on change, without restarting Caddy. `waf` has no default place in Caddy's directive order, so it goes inside `route` (or set `order waf first` in the global options).

## Common file syntax

- One entry per line.
- Leading and trailing whitespace is trimmed.
- Empty lines are skipped.
- Lines starting with `#` are treated as comments and skipped.
- Files are read with UTF-8 expectations (no BOM handling).

## IP blacklist (`ip_blacklist_file`)

- **Configuration directive**: `ip_blacklist_file <path>`
- **Storage**: a [`go-iptrie`](https://github.com/phemmer/go-iptrie) prefix trie. Single addresses are stored as `/32` (IPv4) or `/128` (IPv6) prefixes; CIDR ranges are stored as-is.
- **Lookup path**: at request time the source IP is parsed with `netip.ParseAddr` and a `Contains` check against the trie is performed. If the file is missing, the lookup is a no-op (no requests are blocked by the IP layer).
- **Source IP selection**: `r.RemoteAddr` (host portion) is **always** checked, since it is the only value a client cannot forge. Every hop in `X-Forwarded-For` is checked **in addition**, so a deployment behind a proxy still matches on the forwarded client IP. Consulting the header *instead of* the peer address, as releases before v0.3.8 did, let any blacklisted client bypass the list with one header (GHSA-gfj3-cmff-q8wh's sibling advisory, GHSA-w6gv-76q4-prqg).
- **Host normalisation**: the DNS blacklist lowercases the `Host` header and strips the port and any trailing dot before matching, so `evil.example`, `EVIL.EXAMPLE:8080` and `evil.example.` all match the same entry.
- **Validation**: each entry is parsed first as a CIDR range (`net.ParseCIDR`) and, on failure, as a single IP (`net.ParseIP`). Invalid lines are logged at WARN level and counted as `invalid_entries`; valid lines are counted as `valid_entries`.

### Accepted entry forms

| Form | Example |
|---|---|
| IPv4 single address | `192.0.2.10` |
| IPv4 CIDR | `192.0.2.0/24` |
| IPv6 single address (full or shortened) | `2001:db8::1`, `2001:0db8:85a3:0000:0000:8a2e:0370:7334` |
| IPv6 CIDR | `2001:db8::/32` |
| Comment | `# scanner subnet` |

### Sample file

```text
# Block specific scanners
192.0.2.10
198.51.100.42

# Block ranges
203.0.113.0/24
2001:db8::/32

# Block private ranges (only meaningful behind a trusted proxy)
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
```

### Hot reload

When the IP blacklist file is rewritten, the file watcher (`fsnotify`) triggers `ReloadConfig`, which builds a new trie and atomically swaps it in. In-flight requests continue to see the previous trie; subsequent requests see the new one.

The Tor exit-node fetcher writes its own file (`tor_ip_blacklist_file`); to have those addresses become effective in the IP blacklist they must be appended to the file referenced by `ip_blacklist_file` (or that file must be the Tor file).

## IP blacklist from a URL (`ip_blacklist_url`)

Downloads an IP blacklist and refreshes it on an interval, with no cron job around `ip_blacklist_file`:

```caddyfile
waf {
    rule_file         /etc/caddy/rules.json
    ip_blacklist_file /etc/caddy/ip_blacklist.txt
    ip_blacklist_url  https://example.com/blacklist.txt {
        update_interval 1h
    }
}
```

- **Both lists apply.** An address on either one is blocked, `whitelist_ip` exempts from both, and a hit counts in `ip_blacklist_hits`. The file on disk is never changed.
- **HTTPS only.** Any other URL fails startup, and a redirect to one fails the download.
- **Format**: the [common file syntax](#common-file-syntax), one IP address or CIDR range per line. Archives, CSV and other formats are not read.
- **A download is used whole or not at all.** If the URL does not answer `200` in time, the list is larger than `max_size`, a line is not an IP address or a CIDR range, or there is no entry at all, the last good list stays in use and the failure is logged at ERROR level. The next try is at the next `update_interval`. This is stricter than `ip_blacklist_file`, which skips a malformed line.
- **Restarts**: the last good list is kept in the `waf` folder of [Caddy's data directory](https://caddyserver.com/docs/conventions#data-directory) and used from the start, so a restart while the URL is down does not empty it. On the very first start the list applies once its download is done, since Caddy does not wait for it.
- **A token in the URL** is not logged: log lines show the URL without its query.
- **Reload and shutdown**: the updates stop when Caddy unloads the module, and a download in progress is aborted.

`timeout` and `max_size` are in [configuration.md](configuration.md#ip_blacklist_url-block).

## DNS blacklist (`dns_blacklist_file`)

- **Configuration directive**: `dns_blacklist_file <path>`
- **Storage**: a `map[string]struct{}` for O(1) lookup.
- **Normalisation**: every entry is `strings.ToLower(strings.TrimSpace(line))` at load time. The runtime check normalises `r.Host` the same way.
- **Match semantics**: **exact** match. Subdomains are not implicitly blocked. To block `evil.example.com` and all of its subdomains, list each one individually.
- **Internationalised domains**: store as Punycode (e.g. `xn--80ak6aa92e.com`).
- **Lookup path**: the `Host` header on the request is normalised and looked up; on hit, the request is blocked with `403` and `dns_blacklist_hits` is incremented.

### Sample file

```text
# Phishing
phish.example
malware.example.org

# Punycode form for IDN
xn--80ak6aa92e.com

# Comments are skipped
```

### Hot reload

Identical to the IP blacklist: a file write triggers `ReloadConfig`, which rebuilds the map and swaps it in atomically.

## Counters

| Metric | Source |
|---|---|
| `ip_blacklist_hits` | Incremented every time the IP trie returns a match (see `isIPBlacklisted` in [`blacklist.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/blacklist.go)). |
| `dns_blacklist_hits` | Incremented every time the DNS map returns a match (see `isDNSBlacklisted`). |

Both are reported by the `/waf_metrics` endpoint — see [metrics.md](metrics.md).

## Rule of precedence

In Phase 1 the order is fixed: the IP blacklist is checked first, then the DNS blacklist, then the rate limiter, then GeoIP / ASN. A blacklist match short-circuits the rest of the request — the regex rule engine is not invoked.
