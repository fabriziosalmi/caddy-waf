---
title: "Security posture of caddy-waf"
description: "How caddy-waf resists being turned into a weapon: linear-time RE2 matching, fail-safe behaviour on errors, and secure defaults."
---

# Security posture

Notes on how the WAF itself resists being turned into a weapon — starting with
the regex engine, since a rule-driven WAF is an obvious target for a
regular-expression denial-of-service.

## ReDoS resistance

**caddy-waf is not vulnerable to catastrophic-backtracking ReDoS**, by
construction.

Every rule pattern is compiled with Go's [`regexp`](https://pkg.go.dev/regexp)
package, which uses the **RE2** engine. RE2 matches in time **linear in the
length of the input**, independent of the pattern — it does not backtrack. The
nested-quantifier constructs that make a pattern explode super-linearly under a
backtracking engine (PCRE, Oniguruma, JavaScript, Python's `re`) — `(a+)+`,
`(a|a)*`, `(.*a){n}` — simply run in linear time here. There is **no
backtracking engine anywhere in the match path**, and no PCRE fallback: both the
rule matcher and the rate-limiter path regexes go through `regexp`.

This is enforced two ways in the test suite:

- `TestRE2NeutralisesCatastrophicPatterns` compiles textbook "evil regex"
  patterns and matches them against a 60 KB adversarial input; each must return
  within a wall-clock budget a backtracking engine would blow past.
- `TestRuleCorpusIsReDoSResistant` throws a corpus of adversarial inputs (long
  homogeneous runs with a failing tail, repeated `../`, `%2e`, long query
  streams, …) at **every shipped rule** — the curated sets and every
  `rules/*.json` bundle — and asserts each match completes within budget.

Because RE2 is used, a rule author also **cannot** write a backtracking pattern:
RE2 rejects backreferences and lookaround outright (see
[the rule bundle notes](https://github.com/fabriziosalmi/caddy-waf/blob/main/rules/README.md)),
and `TestBundledRulePatternsCompile` fails CI if a shipped bundle contains one.

### Residual cost is linear, and bounded by request size

RE2 removes the *super-linear* risk; what remains is ordinary linear cost. Total
per-request matching work is roughly **O(input length × rule count)**: a large
body scanned by many phase-2/3 rules is proportionally more work. This is a
capacity/tuning concern, not a ReDoS one, and the lever is **request size**:

- **`max_request_body_size`** (default **10 MB**) caps the body handed to the
  matchers. Lower it if your endpoints never receive large bodies; with
  `block_oversize_request_body` on, a larger body is then refused instead of
  forwarded with an uninspected tail.
- **`max_response_body_size`** does the same for response-phase rules.
- Request line and header sizes are bounded by Caddy's HTTP server limits.

How much work that is, measured for one `application/x-www-form-urlencoded`
POST on an Apple M4 Pro (Go 1.27, one core, in-process):

| Rules loaded | 1 MB body | 10 MB body (the default limit) |
|---|---|---|
| `rules.json` | 0.43 s | 4.2 s |
| `rules.json` + `rules/crs/crs-pl1.json` | 3.6 s | 37 s |

So with the CRS bundle and the default limit, a client that sends a 10 MB
body costs about half a minute of CPU per request. On a server that does not
need such bodies, set `max_request_body_size` to what the application accepts
(1 MB cuts the worst case tenfold).

A per-match timeout was considered and deliberately **not** added: with RE2 the
worst case is already linear and the input is already size-bounded, so a timeout
would add goroutine and cancellation machinery (Go's `regexp` has no native
deadline) to guard against a blowup that cannot happen. Bounding request size is
the simpler, sufficient control.

## Fail-safe behaviour & secure defaults

What the WAF does when something goes wrong, per feature. "Fail-closed" = the
request is blocked or the server refuses to start; "fail-open" = the request is
allowed through.

### Startup (Provision)

Startup is **fail-closed** for anything that would leave the WAF misconfigured:

- **No rule file, or the only rule file is missing / unreadable / invalid JSON /
  has no valid rules** → Provision returns an error and **Caddy refuses to
  start**.
- **A malformed Caddyfile** (unknown directive, bad argument) → startup error.
- **An unreadable IP-blacklist or DNS-blacklist file**, or **invalid rate-limit
  config** → startup error.

Two things are tolerated at startup so a single typo doesn't take the server
down: a **single rule with an uncompilable regex** or an invalid field is
skipped (logged) and the rest of the file loads; a **malformed line in a
blacklist file** is skipped. With several rule files, a file that cannot be
loaded at all refuses startup, even when the others load: the WAF does not come
up with a partial rule set.

A **log file that cannot be opened** (`log_path`, or the default relative `debug.json` of the Caddyfile and
`log.json` of a JSON config, in a working directory the Caddy user cannot
write) does not block startup and does
not weaken the WAF: it logs to the console only, at Error, and every rule,
blacklist and filter is set up as usual. Up to v0.4.19 Provision stopped at that
point and Caddy served requests with no rules, blacklists, rate limit or GeoIP.

A **missing GeoIP database does not block startup**: the country/ASN filter is
left active but with no reader, which matters at request time — see below.

### Rule hot-reload

Hot-reload is **fail-safe**: if an edited rule file becomes invalid (bad JSON,
missing, or produces no rules), the reload **fails and the previously loaded
rules stay in effect** — the WAF is never left running with zero rules by a bad
edit. The failure is logged; fix the file and save again to reload. (Earlier
versions replaced the rule set before validating and could drop to zero rules on
a bad reload; fixed in the #113 audit.)

### Request time

| Feature | On failure | Direction |
|---|---|---|
| **Panic** anywhere in request handling | recovered → **500**, request not forwarded upstream | **fail-closed** |
| **GeoIP / ASN lookup error** (incl. missing DB with the filter enabled) | **403 by default**; allowed only if `geoip_fail_open` is set | **fail-closed by default** |
| **IP blacklist** — unparseable client IP or uninitialised trie | request allowed | fail-open |
| **DNS blacklist** — host not in the (static) set | request allowed | fail-open |
| **Rate limiter** — any non-match / edge | request allowed | fail-open |
| **Value-extraction error** for one target (non-panic) | that target is skipped, other rules still run | fail-open |

The fail-open cases are inherent to how those checks work — they block only on a
positive match, so an error or absence means "no match", i.e. allow. The
fail-closed cases are where an internal error could otherwise let traffic bypass
a control: a panic yields a 500 rather than a silent pass-through, and a GeoIP
error blocks by default.

> [!IMPORTANT]
> If you enable `block_countries` / `whitelist_countries` / `block_asns` but the
> GeoIP database is missing or unreadable, **every request is blocked with 403**
> by default (fail-closed). That is deliberate — a country filter that silently
> stopped filtering would be worse — but if you would rather allow traffic when
> GeoIP is unavailable, set **`geoip_fail_open`**. Make sure the database path is
> correct in the first place.

### Secure defaults

| Setting | Default | Notes |
|---|---|---|
| Blocking | **on** | The WAF blocks when a request's score reaches `anomaly_threshold` or a matched rule has `mode: block`. There is no global detection-only switch; use per-rule `mode: log` to observe without blocking. |
| `anomaly_threshold` | **5** | Lower = stricter. The same default (`5`) applies whether configured via the Caddyfile or raw JSON. |
| `max_request_body_size` | **10 MB** | Caps the body scanned by matchers (see [ReDoS residual cost](#residual-cost-is-linear-and-bounded-by-request-size)). |
| `max_response_body_size` | **10 MB** | Same, for response-phase rules. |
| `geoip_fail_open` | **false** (fail-closed) | A GeoIP lookup error blocks unless this is set. |
| `X-Forwarded-For` trust | **not trusted** | Header-derived client IP is honoured only from configured `trusted_proxies` — see [Client IP](/client-ip). |

## Evasion coverage

A systematic evasion corpus (`evasion_test.go`, issue #112) fires known-malicious
payloads through the WAF wrapped in bypass techniques and asserts they are still
blocked. It doubles as a regression guard — a rule change that lets one through
fails CI. What the shipped `rules.json` handles:

- **Percent-encoding** — one layer is decoded before matching, and rules also
  match common encoded forms directly. Note the matcher keeps the result of the
  transformation chain when it changes the value, so a benign single-encoded
  value (`name=John%20Doe`) is judged decoded, not on its raw `%20`.
- **Double percent-encoding** (`%252e`) — after one decode a `%XX` sequence
  survives, and an encoding meta-rule matches that residual encoding, so a
  doubly-encoded payload does not slip through as plaintext.
- **Case folding** — patterns are case-insensitive (`sCrIpT`, `uNiOn`).
- **SQL comment / whitespace insertion** (`UNION/**/SELECT`, padded spaces) —
  whitespace is compressed and comment sequences are covered.
- **Null-byte truncation** (`%00`) — nulls are stripped before matching.
- **Delivery channel** — SQLi and XSS are inspected in both the query string and
  the request body; command-injection rules cover the query/args and headers.

> [!NOTE]
> **`%uXXXX` (non-standard unicode escapes) are not decoded.** The default
> transformation chain decodes standard `%XX` only. A payload wrapped entirely in
> `%uXXXX` is caught today only when a plaintext token still leaks through
> (e.g. `alert(` in `%u003cscript%u003ealert(1)…`); a fully `%uXXXX`-encoded
> payload with no plaintext can bypass the shipped rules. Decoding `%uXXXX` in the
> default chain is a tracked follow-up.

**Path traversal in the body**: `path-traversal` covers the URI and headers;
`path-traversal-body` adds the request body but fires **only** on high-confidence
input — a repeated `../` (≥2) or a direct sensitive-file path
(`etc/passwd`, `/proc/self/environ`, …) — so a single legitimate `../` in a body
is not blocked. Raw-body traversal that is neither repeated nor a known sensitive
path is intentionally out of scope, to keep false positives off large bodies.

## Related

- [Attack coverage](/attacks) — what the shipped rules detect.
- [Client IP & trusted proxies](/client-ip) — spoofing boundary for
  header-derived client IPs.
- [Security advisories](https://github.com/fabriziosalmi/caddy-waf/security/advisories)
  — report a vulnerability here.
