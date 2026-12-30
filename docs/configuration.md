---
title: "Configuration: every caddy-waf directive"
description: "Every Caddyfile directive and JSON field of the caddy-waf module, the request lifecycle across the four phases, and the order of blocking decisions."
---

# Configuration

This document describes the request lifecycle, every Caddyfile directive recognised by the `waf` block, every JSON-only field on the middleware, and the order in which blocking decisions are taken.

The directive parser is implemented in [`config.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go); the runtime fields are declared on the `Middleware` struct in [`types.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/types.go); the request pipeline lives in [`handler.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/handler.go).

---

## Request lifecycle

For each incoming request, [`Middleware.ServeHTTP`](https://github.com/fabriziosalmi/caddy-waf/blob/main/handler.go) performs the following steps:

1. **Generate a `log_id`** (UUID v4) and propagate it via `context.Context` so all log records for the request can be correlated.
2. **Install a panic recovery** that returns `500 Internal Server Error` on panic and logs the stack trace.
3. **Increment `total_requests`** in the metrics counters.
4. **Initialise `WAFState`** with `TotalScore=0`, `Blocked=false`, `StatusCode=200`, `ResponseWritten=false`.
5. **Phase 1** — pre-request checks, then Phase 1 regex rules. Returns immediately if blocked.
6. **Phase 2** — Phase 2 regex rules. Returns immediately if blocked.
7. **Call the next handler**, capturing its response into a `responseRecorder` (the recorder buffers the body, but delegates `Header()` and `WriteHeader()` directly to the underlying `ResponseWriter`).
8. **Phase 3** — Phase 3 regex rules against captured response headers. Returns immediately if blocked.
9. **Phase 4** — Phase 4 regex rules against the captured response body.
10. If the request matches the configured `metrics_endpoint`, serve the JSON metrics document (see [metrics.md](metrics.md)).
11. Otherwise, copy the recorded response body to the original `ResponseWriter` and increment `allowed_requests`.

### Phase 1 — pre-request checks (in order)

The order below reflects the actual code in [`handler.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/handler.go) (`handlePhase`, `phase==1`):

0. **IP whitelist** — when `whitelist_ip` is configured and the **peer address** matches, steps 1, 4, 5 and 6 below are skipped. See [IP whitelist](#ip-whitelist).
1. **IP blacklist** — always checks `r.RemoteAddr`, plus every `X-Forwarded-For` hop in addition. Match → `403`.
2. **DNS blacklist** — exact (case-insensitive) match against `r.Host`. Match → `403`.
3. **Rate limit** — when configured. Exceeded → `429 Too Many Requests`.
4. **Country whitelist** — when enabled, request is blocked unless the source country is in the list. On lookup failure: `geoip_fail_open` controls behaviour.
5. **ASN block** — when enabled. Match → `403`.
6. **Country blacklist** — when enabled. Match → `403`.
7. **Phase 1 regex rules**.

### Phase 1 / 2 / 3 / 4 regex rule evaluation

Within each phase the runtime iterates over the rules already sorted by descending `priority` (see [rules.md](rules.md)). For each rule:

1. The rule's `targets` are extracted in turn (URI, headers, body, JSON path, …).
2. Each extracted value is matched against the compiled regex.
3. On match:
   - The rule's per-ID hit counter (`atomic.Int64`) is incremented.
   - The per-phase hit counter is incremented.
   - The rule's `score` is added to the blocking score `state.TotalScore` **unless** the rule's `action` is `"log"`, in which case it is added to `state.AdvisoryScore` instead and does not affect the blocking decision (see `log_scores_block` to change this).
   - The request is **blocked** if either of the following is true:
     - `state.TotalScore >= anomaly_threshold`
     - the rule's `action` field equals `"block"`
   - When blocked, `403 Forbidden` is written (or the configured custom response for that status code), and rule processing stops for that phase.
   - When the rule's `action` is `"log"` and neither condition above is true, processing continues with the next target/rule.

> **Note on `log` rules and the threshold.** By default a `log`-mode rule is purely observational: its score is recorded as the advisory score and written to the request log (`advisory_score`; it is not exported by the metrics endpoint) but never pushes a request over `anomaly_threshold`. This means the threshold only ever fires on the accumulation of `block`-mode scores, and several low-confidence `log` signals cannot silently sum into a `403`. Set `log_scores_block` to restore the legacy CRS-style behaviour where every matched rule, regardless of mode, accumulates toward the threshold.

### Blocking precedence summary

```
IP whitelist          (Phase 1, first)          — exempts the four IP-reputation checks below
IP blacklist          (Phase 1, before rules)
DNS blacklist         (Phase 1, before rules)
Rate limit            (Phase 1, before rules)
Country whitelist     (Phase 1, before rules)   — geoip_fail_open governs lookup errors
ASN block             (Phase 1, before rules)
Country blacklist     (Phase 1, before rules)
Phase 1 rules         (priority-ordered)
Phase 2 rules         (priority-ordered)
Phase 3 rules         (response headers, after upstream)
Phase 4 rules         (response body, after upstream)
```

A `block` action from any rule, or any pre-request check above, short-circuits the rest of the pipeline.

### Custom block responses

If `custom_response` is configured for the resulting status code, the registered Content-Type, headers, and body replace the default `Request blocked by WAF. Reason: <reason>` plain-text response.

---

## Caddyfile directives

The full list is the `directiveHandlers` map in [`config.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go). All directives below appear inside a `waf { ... }` block.

| Directive | Arguments | Default | Description |
|---|---|---|---|
| `metrics_endpoint` | `<path>` | unset | URL path for the JSON metrics document (must start with `/`). When unset, no metrics endpoint is exposed. |
| `metrics_allow_from` | `<entry> [<entry> …]` | unset (no restriction) | IP/CIDR allow-list (or the token `private_ranges`) restricting who may reach the dashboard, metrics, and Prometheus endpoints. When unset there is no built-in restriction — protect them with Caddy auth or an internal listener as before. Repeatable. |
| `prometheus_endpoint` | `<path>` | unset | URL path serving the WAF counters and a request-duration histogram in the **Prometheus** text exposition format (must start with `/`). Scrape it directly — no exporter needed. See [Prometheus](/prometheus). |
| `log_path` | `<file>` | `debug.json` (Caddyfile) / `log.json` (Provision fallback) | File path for the JSON log sink. The middleware always writes to stdout in addition. If the file cannot be opened, the WAF logs to stdout only, at Error, and stays fully active. |
| `log_severity` | `debug` \| `info` \| `warn` \| `error` | `info` | Minimum log level for the WAF logger. |
| `log_json` | _(no args)_ | off | Enable JSON-formatted logs. Sets the `LogJSON` boolean to `true`. |
| `log_buffer` | `<positive int>` | `1000` | Capacity of the asynchronous log channel. When full, logs fall back to synchronous emission. |
| `rule_file` | `<file>` | none | Path to a JSON rule file. Repeat the directive to load multiple files. At least one `rule_file` is required. |
| `ip_blacklist_file` | `<file>` | unset | Path to the IP blacklist (single IPs and CIDR ranges). The file is created empty if it does not exist. |
| `ip_blacklist_url` | `<https URL>` + optional block (see below) | unset | An IP blacklist downloaded over HTTPS and refreshed on an interval, in the format of `ip_blacklist_file` and checked next to it. |
| `dns_blacklist_file` | `<file>` | unset | Path to the DNS blacklist (one host per line). The file is created empty if it does not exist. |
| `whitelist_ip` | `<entry> [<entry> …]` | unset | IPs, CIDR ranges, or the token `private_ranges`, exempt from the **IP-reputation** checks. Repeatable. See [IP whitelist](#ip-whitelist). |
| `whitelist_file` | `<file>` | unset | Path to a file of IPs/CIDR ranges (one per line, `#` comments allowed) exempt from the **IP-reputation** checks. Hot-reloaded on change — the whitelist counterpart to `ip_blacklist_file`. See [IP whitelist](#ip-whitelist). |
| `trusted_proxies` | `<entry> [<entry> …]` | unset | Peers allowed to speak for their clients via `X-Forwarded-For` / `client_ip_header`: bare IPs, CIDR ranges, or `private_ranges`. Repeatable. Empty = ignore forwarding headers. See [Client IP & trusted proxies](/client-ip). |
| `client_ip_header` | `<name>` | unset | A single-IP header (e.g. `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`) read for the client IP once the peer is a trusted proxy, instead of `X-Forwarded-For`. |
| `client_ip_source` | `waf` \| `caddy` | `waf` | `caddy` uses the client IP resolved by Caddy's global `trusted_proxies` / `client_ip_headers` server options (which accept IP source modules such as `cloudflare`) instead of the two directives above, which must then be unset. See [Client IP & trusted proxies](/client-ip#let-caddy-resolve-the-client-ip). |
| `anomaly_threshold` | `<positive int>` | `5` | Score at which a request is blocked. Lower values are stricter. The same default (`5`) applies to both the Caddyfile and JSON (Provision) sources. |
| `log_scores_block` | (flag) | off | When present, `log`-mode rule scores count toward `anomaly_threshold` (legacy accumulation). Off by default: `log` rules are advisory and never block on their own. |
| `max_request_body_size` | `<bytes>` | `10485760` (10 MiB) | Upper bound for request body reads via `io.LimitReader`. `0` means "use the default". |
| `block_oversize_request_body` | `[on\|off]` | off | When a request body exceeds `max_request_body_size`, only its prefix is inspected. Off (default), the oversize case is logged and the request is forwarded; on, it fails closed (blocked) so a payload placed past the inspection window cannot evade body rules. A bare directive enables it. |
| `max_response_body_size` | `<bytes>` | `10485760` (10 MiB) | Upper bound on how much of the response body is held in memory for Phase 4 inspection. `0` means "use the default". See [Response body buffering](#response-body-buffering). |
| `block_countries` | `<mmdb> <ISO> [<ISO> …]` | disabled | Block requests whose source country (per the GeoLite2 Country MMDB) is in the list. |
| `whitelist_countries` | `<mmdb> <ISO> [<ISO> …]` | disabled | Allow only requests whose source country is in the list. |
| `block_asns` | `<mmdb> <ASN> [<ASN> …]` | disabled | Block requests whose source IP belongs to one of the listed ASNs. ASN values are decimal integers without a leading `AS`. |
| `geoip_fail_open` | `[true\|false]` | `false` | When a GeoIP/ASN lookup fails (e.g. missing database), allow the request instead of blocking it with `403`. A bare directive enables it. See [Fail-safe behaviour](/security#request-time). |
| `geoip_cache_size` | `<positive int>` | `65536` | Number of client addresses whose GeoIP country is cached. When the cache is full and a new address arrives, the cache is emptied, so memory stays bounded however many distinct addresses arrive. JSON: `geoip_cache_size`. See [Caching](/geoblocking#caching). |
| `custom_response` | `<status> <content-type> <inline-body…>` _or_ `<status> <content-type> <file-path>` | unset | Custom block response. Repeat with different status codes. |
| `redact_sensitive_data` | `[on\|off]` | **on** | Redact sensitive values in logs — both by target-name key and by value content. On by default; disable with `redact_sensitive_data off` (JSON: `false`). The redaction key list is in [`logging.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/logging.go) (`sensitiveKeys`). |
| `tor` | block (see below) | disabled | Enable Tor exit-node blocking. |
| `rate_limit` | block (see below) | disabled | Enable per-IP rate limiting. |

### `rate_limit` block

Parsed in [`config.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go) (`parseRateLimit`).

| Sub-directive | Arguments | Default | Description |
|---|---|---|---|
| `requests` | `<positive int>` | `100` | Maximum requests permitted per `window` per IP (or per `ip+path` when `paths` is set and `match_all_paths=false`). |
| `window` | `<duration>` | `10s` | Length of the fixed window, which starts at a client's first request and resets when it expires. Accepts Go duration syntax (`10s`, `1m`, `1h`). |
| `cleanup_interval` | `<duration>` | `300s` | How often expired entries are swept from the in-memory map. |
| `paths` | `<regex…>` | empty | One or more Go regex patterns. When non-empty and `match_all_paths=false`, only matching paths are rate-limited; non-matching paths bypass the limiter. |
| `match_all_paths` | `true` \| `false` | `false` | When `true`, rate-limit every request regardless of `paths` (key is the IP only). When `false` and `paths` is empty, the limiter is effectively a no-op. |

Behavioural details (see [ratelimit.md](ratelimit.md) for the full discussion):

- The bucket key is `ip` when `match_all_paths=true`, and `ip+path` when matching by `paths`.
- A request is blocked with `429 Too Many Requests` once the bucket exceeds `requests` within `window`.
- Rate-limit metrics are exposed as `rate_limiter_requests` and `rate_limiter_blocked_requests` in `/waf_metrics`.

### `tor` block

Parsed in [`config.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go) (`parseTorBlock`); fetcher in [`tor.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/tor.go).

| Sub-directive | Arguments | Default | Description |
|---|---|---|---|
| `enabled` | `true` \| `false` | `false` | Toggle Tor exit-node fetching. |
| `tor_ip_blacklist_file` | `<file>` | `tor_blacklist.txt` | File where fetched exit-node IPs are persisted. The contents are merged into the IP blacklist file used by `ip_blacklist_file` when configured to point at the same file. |
| `update_interval` | `<duration>` | `24h` | Interval between successful fetches from `https://check.torproject.org/torbulkexitlist`. |
| `retry_on_failure` | `true` \| `false` | `false` | When the fetch fails, retry after `retry_interval` instead of waiting for the next `update_interval` tick. |
| `retry_interval` | `<duration>` | `5m` | Delay between retries when `retry_on_failure=true`. |

The HTTP client used for the fetch has a 30 s timeout. A custom URL can be supplied via JSON only — see [the JSON-only fields](#json-only-fields) below.

### `ip_blacklist_url` block

Parsed in [`config.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go) (`parseIPBlacklistURL`); updater in [`ip_blacklist_url.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/ip_blacklist_url.go).

```caddyfile
ip_blacklist_url https://example.com/blacklist.txt {
    update_interval 1h
    timeout         30s
    max_size        10485760
}
```

| Sub-directive | Arguments | Default | Description |
|---|---|---|---|
| `update_interval` | `<duration>` | `24h` | Time between two downloads. The first one begins when the module is loaded. |
| `timeout` | `<duration>` | `30s` | Limit for a whole download, from connecting to the last byte. |
| `max_size` | `<bytes>` | `10485760` (10 MiB) | Largest list accepted, measured after decompression. A larger one is refused, not cut. |

JSON: `"ip_blacklist_url": {"url": "https://example.com/blacklist.txt", "update_interval": "1h", "timeout": "30s", "max_size": 10485760}`. What happens when a download fails: [IP blacklist from a URL](blacklists.md#ip-blacklist-from-a-url-ip_blacklist_url).

### `custom_response` directive

Two forms are accepted:

```caddyfile
custom_response 403 application/json error.json     # body loaded from file
custom_response 429 text/plain Too many requests.   # inline body (joined with spaces)
```

- The status code must satisfy `100 <= code <= 599`.
- A second `custom_response` for the same status code is rejected.
- The Content-Type is the second token; everything that follows is either the file path or the inline body.

### Defaults set by the parser

When the `waf` block is parsed, [`UnmarshalCaddyfile`](https://github.com/fabriziosalmi/caddy-waf/blob/main/config.go) sets the following defaults before processing directives:

| Field | Default |
|---|---|
| `LogSeverity` | `info` |
| `LogJSON` | `false` |
| `AnomalyThreshold` | `5` |
| `CountryBlacklist.Enabled` | `false` |
| `CountryWhitelist.Enabled` | `false` |
| `BlockASNs.Enabled` | `false` |
| `LogFilePath` | `debug.json` |
| `RedactSensitiveData` | unset (`nil`) → redaction **on** (disable with `redact_sensitive_data off`) |
| `LogBuffer` | `1000` |
| `Tor.Enabled` | `false` |
| `Tor.TORIPBlacklistFile` | `tor_blacklist.txt` |
| `Tor.UpdateInterval` | `24h` |
| `Tor.RetryOnFailure` | `false` |
| `Tor.RetryInterval` | `5m` |

Additional defaults applied during `Provision` (after Caddyfile parsing):

- If `LogSeverity` is empty → `info`.
- If `LogFilePath` is empty → `log.json` (Provision fallback differs from the parser default).
- If `AnomalyThreshold <= 0` → `5` (`defaultAnomalyThreshold`, the same value the Caddyfile parser sets).

---

## JSON-only fields

The following fields exist on the `Middleware` struct (in [`types.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/types.go)) and are honoured by the runtime, but are **not** wired up to the Caddyfile parser. To set them, configure Caddy via JSON instead of a Caddyfile.

| Field | JSON key | Type | Default | Description |
|---|---|---|---|---|
| `GeoIPFailOpen` | `geoip_fail_open` | bool | `false` | When `true`, a GeoIP/ASN lookup error allows the request through; otherwise the request is blocked with `403`. |
| `CustomResponses` | `custom_responses` | map[int]CustomBlockResponse | unset | Same as the `custom_response` directive but as a JSON map of status codes. |
| `Tor.CustomTORExitNodeURL` | `tor.custom_tor_exit_node_url` | string | `https://check.torproject.org/torbulkexitlist` | Override URL for the exit-node feed. |

Additionally:

- `geoIPLookupFallbackBehavior` is configured on the `GeoIPHandler` programmatically (see [`caddywaf.go`](https://github.com/fabriziosalmi/caddy-waf/blob/main/caddywaf.go), `Provision`); it does not currently have a Caddyfile or JSON tag.

A JSON config snippet equivalent to the minimal Caddyfile:

```json
{
  "handler": "waf",
  "rule_files": ["rules.json"],
  "ip_blacklist_file": "ip_blacklist.txt",
  "dns_blacklist_file": "dns_blacklist.txt",
  "metrics_endpoint": "/waf_metrics",
  "anomaly_threshold": 20,
  "max_request_body_size": 20971520,
  "max_response_body_size": 20971520,
  "geoip_fail_open": true
}
```

---

## IP whitelist

`whitelist_ip` exempts an address from the checks that judge a client by *where
it comes from*, without switching the WAF off for it.

```caddyfile
waf {
    rule_file rules.json

    # The token expands to Caddy's own private_ranges set.
    whitelist_ip private_ranges

    # Bare IPs and CIDR ranges work too, and the directive is repeatable.
    whitelist_ip 203.0.113.4 198.51.100.0/24
}
```

`private_ranges` expands to exactly the set Caddy uses for its own placeholder:
`192.168.0.0/16`, `172.16.0.0/12`, `10.0.0.0/8`, `127.0.0.1/8`, `fd00::/8`,
`::1`. Deliberately identical rather than "improved" — a WAF and the server in
front of it disagreeing about which addresses are private is how bypasses get
built.

### From a file (`whitelist_file`)

For a long or externally-maintained allowlist — a cloud provider's published
ranges, a partner's egress IPs, country-blocking exceptions — point
`whitelist_file` at a text file of IPs and CIDR ranges, one per line (`#`
comments and blank lines are ignored):

```caddyfile
waf {
    whitelist_file /etc/caddy/allowlist.txt
    # Combine with inline entries; both feed the same whitelist.
    whitelist_ip private_ranges
}
```

The file is **hot-reloaded** on change, exactly like `ip_blacklist_file`, so a
job that refreshes the list (fetching a provider's ranges, say) takes effect
without a restart. The file need not exist at startup — it is skipped with a
warning and picked up when it appears. A malformed line is skipped with a
warning rather than failing the whole load, so one bad entry in a maintained
feed does not drop every exemption. Inline `whitelist_ip` entries, by contrast,
are validated strictly and fail startup on a typo.

An entry that does not parse fails startup. It is not skipped with a warning:
silently dropping an entry leaves the operator believing an address is exempt
when it is not.

### What the exemption covers

| Check | Exempt? |
|---|---|
| IP blacklist (including Tor exit nodes fed into it) | **yes** |
| `whitelist_countries` / `block_countries` (GeoIP) | **yes** |
| `block_asns` | **yes** |
| DNS blacklist | no — it judges the requested host, not the client |
| Rate limiting | no |
| Regex rules, all four phases | no |

This is the point of the feature rather than a limitation. The case it solves
([#137](https://github.com/fabriziosalmi/caddy-waf/issues/137)) is a private
address being blocked by `whitelist_countries` because it has no geolocation.
The answer to that is to exempt it from geolocation — not to stop inspecting its
requests.

Previously the only workaround was `geoip_fail_open`, which lets *every*
unresolvable address through, or maintaining two site blocks with separate rule
sets.

### It matches the peer address only

The whitelist reads `r.RemoteAddr` and **never** `X-Forwarded-For`. That is the
opposite of the blacklist, which checks the peer address *and* every forwarded
hop, and the asymmetry is deliberate:

- When **blocking**, consulting extra addresses can only block more. Safe.
- When **allowing**, honouring a client-supplied header would let anyone send
  `X-Forwarded-For: 10.0.0.1` and exempt themselves from the blacklist, the
  country filter and the ASN filter in one move.

The peer address is the only value a client cannot forge, so it is the only one
trusted here.

> [!WARNING]
> **`private_ranges` is only safe when caddy-waf is the edge.**
>
> Because the check is on the peer address, running caddy-waf *behind* another
> proxy means the peer is that proxy — typically a loopback or private address.
> Whitelisting `private_ranges` would then exempt **every** request arriving
> through it, silently disabling the IP blacklist, the country filter and the ASN
> filter for all traffic.
>
> The WAF logs a warning at startup when `private_ranges` is whitelisted, for
> exactly this reason.
>
> **Listing specific client addresses is not a workaround.** Behind a proxy the
> peer address is *always* that proxy, so no entry naming a real client will ever
> match — the only address `whitelist_ip` can match is the proxy itself, which
> exempts all traffic through it. In that topology the directive cannot express
> "exempt this client" at all.
>
> Behind a proxy, use [`trusted_proxies`](#client-ip--trusted-proxies) to act on
> the forwarded client address safely, or leave `whitelist_ip` unset, or place
> the WAF at the edge where the peer address is the client.

## Client IP & trusted proxies

By default the WAF judges a request by its **peer address** and **ignores
`X-Forwarded-For`** — a direct client cannot spoof a forwarding header. Behind a
reverse proxy or CDN, `trusted_proxies` names the peers allowed to speak for
their clients, and only then is the forwarded client honoured (via
`X-Forwarded-For`, right-to-left, or a `client_ip_header` such as
`CF-Connecting-IP`). The resolved client IP feeds the rate limiter, the GeoIP
country/ASN filters and the `REMOTE_IP` target.

The default is secure — **behind a CDN you must configure `trusted_proxies`** or
those controls judge the proxy's address. See
**[Client IP & trusted proxies](/client-ip)** for the full model, the Cloudflare
example and the migration note.

---

## Response body buffering

Phase 4 rules match against the response body, which means the WAF has to hold
the body until it has been inspected. That buffering is bounded on two axes:

1. **It only happens when it is needed.** If no Phase 4 rule is loaded, the
   response is never copied — it is forwarded to the client as the upstream
   produces it. The bundled `rules.json` contains no Phase 4 rules, so the
   default configuration does no response buffering at all.
2. **It never exceeds `max_response_body_size`** (default 10 MiB). Once a
   response outgrows the budget, the WAF writes out what it holds and streams
   the remainder directly to the client. The same release happens as soon as the
   upstream flushes, so server-sent events and chunked streaming are not stalled
   waiting for the budget to fill.

When a response is released early it cannot be blocked, because part of it is
already on the wire. The WAF logs this at `warn` level rather than silently
scoring a truncated body:

```
WARN  Response body exceeded the WAF inspection limit; Phase 4 rules were not applied  {"log_id":"…","max_response_body_size":10485760}
```

Raise `max_response_body_size` if you need Phase 4 rules to cover larger
responses, keeping in mind that the value is the per-in-flight-request memory
ceiling the WAF may occupy.

### Protocol upgrades (WebSocket)

A `101 Switching Protocols` response from `reverse_proxy` passes through the
WAF like any other status line: Phase 3 rules see its headers first and can
block it, in which case the client receives the block response and the
connection is never upgraded. Once the upgrade goes through, the connection is
no longer HTTP and the WAF does not inspect the traffic on it, so Phase 4 rules
do not apply. With Phase 4 rules loaded the WAF logs this at `info` level:

```
INFO  Connection was upgraded to another protocol; Phase 4 rules do not apply to it  {"log_id":"…","status_code":101}
```

---

## Validation

`Middleware.Validate` (called by Caddy after `Provision`) enforces:

- `anomaly_threshold` ≥ 0
- `max_request_body_size` ≥ 0
- `max_response_body_size` ≥ 0
- `log_buffer` ≥ 0
- `geoip_cache_size` ≥ 0 (`0` means the default)
- When `rate_limit.requests > 0`: `window > 0` and `cleanup_interval > 0`

Any of these failing aborts startup with a descriptive error.

---

## Reload semantics

The middleware installs `fsnotify` watchers on `rule_files` and the IP / DNS blacklist files. On a `WRITE` event:

- If the modified path contains the substring `rule`, [`ReloadRules`](https://github.com/fabriziosalmi/caddy-waf/blob/main/caddywaf.go) re-parses every configured rule file atomically and replaces the in-memory rule map.
- Otherwise, [`ReloadConfig`](https://github.com/fabriziosalmi/caddy-waf/blob/main/caddywaf.go) reloads the IP blacklist, DNS blacklist, **and** the rule files.

A reload does **not** rebuild the rate limiter, the GeoIP database handles, the Tor schedule, or any other Caddyfile-only setting. To apply such changes, run `caddy reload` so Caddy re-runs `Provision`.

See [dynamicupdates.md](dynamicupdates.md) for the full reload matrix.

---

## Worked example

The repository ships a complete Caddyfile in [`Caddyfile`](https://github.com/fabriziosalmi/caddy-waf/blob/main/Caddyfile). A condensed excerpt:

```caddyfile
:8080 {
    route {
        waf {
            metrics_endpoint  /waf_metrics
            anomaly_threshold 20

            rule_file rules.json

            ip_blacklist_file  ip_blacklist.txt
            dns_blacklist_file dns_blacklist.txt

            block_countries     GeoLite2-Country.mmdb RU CN KP
            whitelist_countries GeoLite2-Country.mmdb US

            custom_response 403 application/json error.json

            rate_limit {
                requests         100
                window           10s
                cleanup_interval 5m
                paths            /api/v1/.*
                match_all_paths  false
            }

            tor {
                enabled               true
                tor_ip_blacklist_file tor_blacklist.txt
                update_interval       24h
                retry_on_failure      true
                retry_interval        1h
            }

            log_severity info
            log_json
            log_path     debug.json
        }

        respond "Hello world!" 200
    }
}
```

> When both `block_countries` and `whitelist_countries` are configured with the same MMDB and the **same** ISO code, the whitelist wins because it is evaluated first in Phase 1.
