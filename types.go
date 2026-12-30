package caddywaf

import (
	"encoding/json"
	"os"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/oschwald/maxminddb-golang"
	"github.com/phemmer/go-iptrie"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Package caddywaf is a Caddy module providing web application firewall functionality.

// ==================== Constants and Globals ====================

var (
	_ caddy.Module                = (*Middleware)(nil)
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil)
)

// Define custom types for rule hits
type (
	RuleID   string
	HitCount int
)

// RuleCache caches compiled regex patterns for rules.
type RuleCache struct {
	mu    sync.RWMutex
	rules map[string]*regexp.Regexp
}

// CountryAccessFilter struct
type CountryAccessFilter struct {
	Enabled     bool              `json:"enabled"`
	CountryList []string          `json:"country_list"`
	GeoIPDBPath string            `json:"geoip_db_path"`
	geoIP       *maxminddb.Reader `json:"-"` // Explicitly mark as not serialized
}

// ASNAccessFilter struct
type ASNAccessFilter struct {
	Enabled     bool              `json:"enabled"`
	BlockedASNs []string          `json:"blocked_asns"`
	GeoIPDBPath string            `json:"geoip_db_path"`
	geoIP       *maxminddb.Reader `json:"-"` // Explicitly mark as not serialized
}

// GeoIPRecord struct
type GeoIPRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// ASNRecord struct
type ASNRecord struct {
	AutonomousSystemOrganization string `maxminddb:"autonomous_system_organization"`
	AutonomousSystemNumber       uint   `maxminddb:"autonomous_system_number"`
}

// RuleAction is the closed set of actions a rule may take. It is a named type
// rather than a bare string so the domain concept is explicit and comparisons
// go through the constants below; load-time validation (Rule validation in
// rules.go) rejects any value other than the two constants.
type RuleAction string

const (
	// RuleActionBlock blocks the request on the first match.
	RuleActionBlock RuleAction = "block"
	// RuleActionLog records the match (and contributes its score) without blocking.
	RuleActionLog RuleAction = "log"
)

// Valid reports whether a is one of the recognised actions. An empty action is
// treated as valid here (it defaults to score-only/log behaviour downstream);
// Rule validation enforces the block/log set for non-empty values.
func (a RuleAction) Valid() bool {
	return a == "" || a == RuleActionBlock || a == RuleActionLog
}

// Rule struct
type Rule struct {
	ID          string     `json:"id"`
	Phase       int        `json:"phase"`
	Pattern     string     `json:"pattern"`
	Targets     []string   `json:"targets"`
	Severity    string     `json:"severity"` // Used for logging only
	Score       int        `json:"score"`
	Action      RuleAction `json:"action"` // block or log; "mode" is accepted as an alias, see UnmarshalJSON
	Description string     `json:"description"`
	// Transformations is an optional per-rule ModSecurity/CRS-style pipeline
	// (e.g. ["urlDecodeUni","removeNulls","replaceComments"]) applied to the
	// extracted value before matching. A pointer so JSON can distinguish an
	// absent field (use the per-target default chain) from an explicit empty
	// array (apply no transformation). Names are matched case-insensitively and
	// an optional "t:" prefix is accepted.
	Transformations *[]string `json:"transformations,omitempty"`
	regex           *regexp.Regexp
	Priority        int // New field for rule priority
}

// UnmarshalJSON reads the rule action from the "action" key, which every
// shipped rule file uses, and falls back to "mode" so rule files written
// against the earlier documentation (which named the key "mode") keep working.
// Precedence is by key presence, not value: when "action" is present it wins
// even if it is empty, so a legacy "mode" can be overridden explicitly.
func (r *Rule) UnmarshalJSON(data []byte) error {
	type plain Rule // no methods, so json.Unmarshal does not recurse into this one
	aux := struct {
		*plain
		Action *string `json:"action"` // shadows plain.Action so presence is visible
		Mode   *string `json:"mode"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	switch {
	case aux.Action != nil:
		r.Action = RuleAction(*aux.Action)
	case aux.Mode != nil:
		r.Action = RuleAction(*aux.Mode)
	}
	return nil
}

// CustomBlockResponse struct
type CustomBlockResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       string
}

// WAFState struct
type WAFState struct {
	TotalScore      int // score that drives the blocking decision
	AdvisoryScore   int // score contributed by log-action rules (never blocks unless LogScoresBlock)
	Blocked         bool
	StatusCode      int
	ResponseWritten bool
}

// blockRecord is one entry in the recent-blocks ring the metrics endpoint
// exposes for the dashboard (#143). Blocked requests only.
type blockRecord struct {
	TS      int64  `json:"ts_ms"`
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	RuleID  string `json:"rule_id,omitempty"`
	Status  int    `json:"status"`
	Score   int    `json:"score"`
	Country string `json:"country,omitempty"`
}

// Middleware is the main WAF middleware struct that implements Caddy's
// Module, Provisioner, Validator, and MiddlewareHandler interfaces.
//
// It provides comprehensive web application firewall functionality including:
//   - Rule-based request filtering
//   - IP and DNS blacklisting
//   - Geographic access control
//   - Rate limiting
//   - Anomaly detection
//   - Custom response handling
//   - Real-time metrics and monitoring
//
// The middleware can be configured via Caddyfile or JSON and integrates
// seamlessly into Caddy's request processing pipeline.
type Middleware struct {
	mu sync.RWMutex

	RuleFiles       []string `json:"rule_files"`
	IPBlacklistFile string   `json:"ip_blacklist_file"`
	// IPBlacklistURL is an optional second IP blacklist, downloaded over HTTPS
	// and refreshed on an interval. See ip_blacklist_url.
	IPBlacklistURL *IPBlacklistURLConfig `json:"ip_blacklist_url,omitempty"`
	// IPWhitelist holds entries exempt from the IP-reputation checks: bare IPs,
	// CIDR ranges, or the token "private_ranges". See whitelist_ip in
	// docs/configuration.md.
	IPWhitelist []string `json:"ip_whitelist,omitempty"`
	// IPWhitelistFile is an optional file of IP/CIDR entries exempt from the
	// IP-reputation checks, one per line (# comments allowed). It is hot-reloaded
	// on change, the whitelist counterpart to ip_blacklist_file. See whitelist_file.
	IPWhitelistFile string `json:"ip_whitelist_file,omitempty"`
	// TrustedProxies is the trust boundary for X-Forwarded-For: forwarding
	// headers are honoured only when the immediate peer is within this set (bare
	// IPs, CIDR ranges, or the token private_ranges). Empty means the peer
	// address is always used and forwarding headers are ignored. See #94.
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// ClientIPHeader, when set (e.g. CF-Connecting-IP), is consulted for the
	// client IP instead of X-Forwarded-For once the peer is a trusted proxy.
	ClientIPHeader string `json:"client_ip_header,omitempty"`
	// ClientIPSource selects who resolves the client IP: "waf" (default) uses
	// trusted_proxies and client_ip_header above; "caddy" uses the client IP
	// Caddy's server already resolved (the client_ip request variable, governed
	// by the global trusted_proxies and client_ip_headers server options, which
	// accept IP source modules such as cloudflare). See docs/client-ip.md.
	ClientIPSource   string       `json:"client_ip_source,omitempty"`
	trustedProxies   *iptrie.Trie `json:"-"`
	DNSBlacklistFile string       `json:"dns_blacklist_file"`
	AnomalyThreshold int          `json:"anomaly_threshold"`
	// LogScoresBlock controls whether a rule with action "log" contributes to
	// the anomaly score that drives the blocking decision. Default false: log
	// rules are observational and never push a request over the threshold on
	// their own -- the score is still recorded as WAFState.AdvisoryScore and
	// written to the request logs (it is not exported by the metrics endpoint).
	// Set true to restore the legacy behaviour where every matched rule,
	// regardless of action, accumulates toward the block threshold.
	LogScoresBlock   bool                `json:"log_scores_block,omitempty"`
	CountryBlacklist CountryAccessFilter `json:"country_blacklist"`
	CountryWhitelist CountryAccessFilter `json:"country_whitelist"`
	BlockASNs        ASNAccessFilter     `json:"block_asns"`
	Rules            map[int][]Rule      `json:"-"`
	ipBlacklist      *iptrie.Trie        `json:"-"`
	urlIPBlacklist   *iptrie.Trie        `json:"-"` // the list of IPBlacklistURL, nil until there is one
	ipWhitelist      *iptrie.Trie        `json:"-"`
	dnsBlacklist     map[string]struct{} `json:"-"` // Changed to map[string]struct{}
	logger           *zap.Logger
	LogSeverity      string `json:"log_severity,omitempty"`
	LogJSON          bool   `json:"log_json,omitempty"`
	logLevel         zapcore.Level
	isShuttingDown   bool

	geoIPLookupFallbackBehavior string

	CustomResponses map[int]CustomBlockResponse `json:"custom_responses,omitempty"`
	LogFilePath     string
	LogBuffer       int `json:"log_buffer,omitempty"` // Add the LogBuffer field
	// RedactSensitiveData controls redaction of sensitive values in logs. A
	// pointer so an omitted value (nil) can default to ON for both the Caddyfile
	// and JSON sources without the two diverging; resolve it via redactEnabled().
	// Set false explicitly (`redact_sensitive_data off` / JSON false) to disable.
	RedactSensitiveData *bool `json:"redact_sensitive_data,omitempty"`
	MaxRequestBodySize  int64 `json:"max_request_body_size,omitempty"`
	MaxResponseBodySize int64 `json:"max_response_body_size,omitempty"`
	GeoIPFailOpen       bool  `json:"geoip_fail_open,omitempty"`
	// GeoIPCacheSize is the number of client addresses whose GeoIP country
	// record is cached. Zero means DefaultGeoIPCacheSize.
	GeoIPCacheSize int `json:"geoip_cache_size,omitempty"`
	// BlockOversizeRequestBody, when true, blocks a request whose body exceeds
	// MaxRequestBodySize instead of forwarding the un-inspected tail. Off by
	// default so large legitimate bodies keep streaming; on, it closes the
	// inspection-window evasion where a payload is placed past the window.
	BlockOversizeRequestBody bool `json:"block_oversize_request_body,omitempty"`
	// MetricsAllowFrom optionally restricts the dashboard/metrics/prometheus
	// endpoints to a set of client IPs/CIDRs (or the private_ranges token). Empty
	// means no built-in restriction (the operator must front them). Compiled into
	// metricsAllowTrie at Provision.
	MetricsAllowFrom []string     `json:"metrics_allow_from,omitempty"`
	metricsAllowTrie *iptrie.Trie `json:"-"`

	ruleHits        sync.Map `json:"-"`
	MetricsEndpoint string   `json:"metrics_endpoint,omitempty"`
	// DashboardEndpoint, when set (and the binary is built with the `with_ui`
	// tag), serves the built-in read-only dashboard at this path, same-origin
	// with metrics_endpoint. Opt-in at two levels: build tag + this directive.
	DashboardEndpoint string `json:"dashboard_endpoint,omitempty"`
	// PrometheusEndpoint, when set, serves the WAF counters in the Prometheus
	// text exposition format at this path (native scraping, no exporter needed).
	PrometheusEndpoint string `json:"prometheus_endpoint,omitempty"`

	configLoader          *ConfigLoader
	blacklistLoader       *BlacklistLoader
	geoIPHandler          *GeoIPHandler
	requestValueExtractor *RequestValueExtractor

	RateLimit   RateLimit
	rateLimiter *RateLimiter

	// Process-local request counters, incremented on every request. Atomic so
	// the hot path takes no lock for them (#116) -- muMetrics now guards only the
	// ruleHitsByPhase map below.
	totalRequests   atomic.Int64
	blockedRequests atomic.Int64
	allowedRequests atomic.Int64
	ruleHitsByPhase map[int]int64
	geoIPStats      map[string]int64 // Key: country code, Value: count
	muMetrics       sync.RWMutex     // Guards the ruleHitsByPhase map

	// Observability for the built-in dashboard (#143 M1). geoIPStats above holds
	// per-country BLOCK counts; the fields below and it are all guarded by muObs.
	provisionTime   time.Time
	muObs           sync.Mutex
	recentBlocks    []blockRecord    // bounded ring, oldest first
	topIPsBlocked   map[string]int64 // bounded
	blockedByReason map[string]int64

	// Request-duration histogram (Prometheus), updated lock-free on the hot path.
	latencyBuckets [numLatencyBuckets]atomic.Uint64
	latencySumBits atomic.Uint64
	latencyCount   atomic.Uint64

	rateLimiterBlockedRequests int64        // Add rate limiter blocked requests metric
	muRateLimiterMetrics       sync.RWMutex // Mutex to protect rate limiter metrics

	geoIPBlocked atomic.Int64

	Tor TorConfig `json:"tor,omitempty"`

	logChan     chan LogEntry // Buffered channel for log entries
	logStop     chan struct{} // Closed by StopLogWorker; logChan itself is never closed
	logStopOnce sync.Once
	logDone     chan struct{} // Closed by the logging worker once it has exited

	// logFile is the file behind the file copy of the log, closed in Shutdown.
	logFile *os.File

	// watcherStop is closed in Shutdown to stop the per-file fsnotify watcher
	// goroutines started in Provision; watcherWG waits for them to exit, so a
	// Caddy reload does not leak the old module's watchers or their inotify handles.
	watcherStop chan struct{}
	watcherWG   sync.WaitGroup
	// addWatch, when set, replaces fsnotify's Watcher.Add in startFileWatcher,
	// so a test can make the first Add fail the way kqueue does.
	addWatch func(w *fsnotify.Watcher, dir string) error

	ruleCache *RuleCache // New field for RuleCache

	// releaseMu orders Shutdown's release of the loaded data (releaseLoadedData)
	// against the phase evaluations that read it: a phase holds it for reading
	// while it runs, the release takes it for writing. released is set under it.
	releaseMu sync.RWMutex
	released  bool

	IPBlacklistBlockCount  int64 `json:"ip_blacklist_hits"`
	muIPBlacklistMetrics   sync.Mutex
	DNSBlacklistBlockCount int64 `json:"dns_blacklist_hits"`
	muDNSBlacklistMetrics  sync.Mutex
}

// ==================== Constructors (New functions) ====================

// NewRuleCache creates a new RuleCache.
func NewRuleCache() *RuleCache {
	return &RuleCache{
		rules: make(map[string]*regexp.Regexp),
	}
}

// ==================== RuleCache Methods ====================

// Get retrieves a compiled regex pattern from the cache.
func (rc *RuleCache) Get(ruleID string) (*regexp.Regexp, bool) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	regex, exists := rc.rules[ruleID]
	return regex, exists
}

// Set stores a compiled regex pattern in the cache.
func (rc *RuleCache) Set(ruleID string, regex *regexp.Regexp) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.rules[ruleID] = regex
}
