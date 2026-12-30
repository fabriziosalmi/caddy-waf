package caddywaf

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// ConfigLoader structure to encapsulate loading and parsing logic
type ConfigLoader struct {
	logger *zap.Logger
}

func NewConfigLoader(logger *zap.Logger) *ConfigLoader {
	return &ConfigLoader{logger: logger}
}

// parseMetricsEndpoint parses the metrics_endpoint directive.
func (cl *ConfigLoader) parseMetricsEndpoint(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.MetricsEndpoint = d.Val()
	cl.logger.Debug("Metrics endpoint configured",
		zap.String("endpoint", m.MetricsEndpoint),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

// parseDashboard parses the dashboard directive: the path at which the built-in
// read-only dashboard is served. Only effective in a binary built with the
// `with_ui` tag; otherwise the path returns a short notice.
func (cl *ConfigLoader) parseDashboard(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.DashboardEndpoint = d.Val()
	cl.logger.Info("Dashboard endpoint configured", zap.String("endpoint", m.DashboardEndpoint))
	return nil
}

// parsePrometheusEndpoint parses the prometheus_endpoint directive: the path at
// which the WAF counters are served in the Prometheus text exposition format.
func (cl *ConfigLoader) parsePrometheusEndpoint(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.PrometheusEndpoint = d.Val()
	cl.logger.Info("Prometheus endpoint configured", zap.String("endpoint", m.PrometheusEndpoint))
	return nil
}

// parseLogPath parses the log_path directive.
func (cl *ConfigLoader) parseLogPath(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.LogFilePath = d.Val()
	cl.logger.Debug("Log file path configured",
		zap.String("path", m.LogFilePath),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

// parseRateLimit parses the rate_limit directive.
func (cl *ConfigLoader) parseRateLimit(d *caddyfile.Dispenser, m *Middleware) error {
	if m.RateLimit.Requests > 0 {
		return d.Err("rate_limit directive already specified")
	}

	rl := RateLimit{
		Requests:        100,               // Default requests
		Window:          10 * time.Second,  // Default window
		CleanupInterval: 300 * time.Second, // Default cleanup interval
		MatchAllPaths:   false,             // Default to false
	}

	for nesting := d.Nesting(); d.NextBlock(nesting); {
		option := d.Val()
		switch option {
		case "requests":
			reqs, err := cl.parsePositiveInteger(d, "requests")
			if err != nil {
				return err
			}
			rl.Requests = reqs
			cl.logger.Debug("Rate limit requests set", zap.Int("requests", rl.Requests))

		case "window":
			window, err := cl.parseDuration(d, "window")
			if err != nil {
				return err
			}
			rl.Window = window
			cl.logger.Debug("Rate limit window set", zap.Duration("window", rl.Window))

		case "cleanup_interval":
			interval, err := cl.parseDuration(d, "cleanup_interval")
			if err != nil {
				return err
			}
			rl.CleanupInterval = interval
			cl.logger.Debug("Rate limit cleanup interval set", zap.Duration("cleanup_interval", rl.CleanupInterval))

		case "paths":
			paths := d.RemainingArgs()
			if len(paths) == 0 {
				return d.Err("paths option requires at least one path")
			}
			rl.Paths = paths
			cl.logger.Debug("Rate limit paths configured", zap.Strings("paths", rl.Paths))

		case "match_all_paths":
			matchAllPaths, err := cl.parseBool(d, "match_all_paths")
			if err != nil {
				return err
			}
			rl.MatchAllPaths = matchAllPaths
			cl.logger.Debug("Rate limit match_all_paths set", zap.Bool("match_all_paths", rl.MatchAllPaths))

		case "max_entries":
			maxEntries, err := cl.parsePositiveInteger(d, "max_entries")
			if err != nil {
				return err
			}
			rl.MaxEntries = maxEntries
			cl.logger.Debug("Rate limit max_entries set", zap.Int("max_entries", rl.MaxEntries))

		default:
			return d.Errf("unrecognized rate_limit option: %s", option)
		}
	}

	if rl.Requests <= 0 || rl.Window <= 0 {
		return d.Err("requests and window in rate_limit must be positive values")
	}

	m.RateLimit = rl
	cl.logger.Debug("Rate limit configuration applied", zap.Any("rate_limit", m.RateLimit), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// UnmarshalCaddyfile is the primary parsing function for the middleware configuration.
func (cl *ConfigLoader) UnmarshalCaddyfile(d *caddyfile.Dispenser, m *Middleware) error {
	if cl.logger == nil {
		cl.logger = zap.NewNop()
	}

	// Initialize TorConfig with default values
	m.Tor = TorConfig{
		Enabled:            false,               // Default to disabled
		TORIPBlacklistFile: "tor_blacklist.txt", // Default file
		UpdateInterval:     "24h",               // Default interval
		RetryOnFailure:     false,               // Default to disabled
		RetryInterval:      "5m",                // Default retry interval
	}

	cl.logger.Debug("Parsing WAF configuration", zap.String("file", d.File()), zap.Int("line", d.Line()))

	// Set default values
	m.LogSeverity = "info"
	m.LogJSON = false
	m.AnomalyThreshold = defaultAnomalyThreshold // shared with the JSON Provision fallback so both sources agree
	m.CountryBlacklist.Enabled = false
	m.CountryWhitelist.Enabled = false
	m.LogFilePath = "debug.json"
	// RedactSensitiveData is left nil here so it defaults ON via redactEnabled(),
	// consistently for both the Caddyfile and JSON sources; `redact_sensitive_data off` disables it.
	m.LogBuffer = 1000
	m.BlockASNs.Enabled = false // Default to false

	directiveHandlers := map[string]func(d *caddyfile.Dispenser, m *Middleware) error{
		"metrics_endpoint":            cl.parseMetricsEndpoint,
		"dashboard":                   cl.parseDashboard,
		"prometheus_endpoint":         cl.parsePrometheusEndpoint,
		"log_path":                    cl.parseLogPath,
		"rate_limit":                  cl.parseRateLimit,
		"block_countries":             cl.parseCountryBlockDirective(true),  // Use directive-specific helper
		"whitelist_countries":         cl.parseCountryBlockDirective(false), // Use directive-specific helper
		"block_asns":                  cl.parseBlockASNsDirective,           // Add ASN block directive
		"geoip_fail_open":             cl.parseGeoIPFailOpen,
		"geoip_cache_size":            cl.parseGeoIPCacheSize,
		"log_severity":                cl.parseLogSeverity,
		"log_json":                    cl.parseLogJSON,
		"rule_file":                   cl.parseRuleFile,
		"ip_blacklist_file":           cl.parseBlacklistFileDirective(true), // Use directive-specific helper
		"ip_blacklist_url":            cl.parseIPBlacklistURL,
		"whitelist_ip":                cl.parseWhitelistIP,
		"whitelist_file":              cl.parseWhitelistFile,
		"trusted_proxies":             cl.parseTrustedProxies,
		"client_ip_header":            cl.parseClientIPHeader,
		"client_ip_source":            cl.parseClientIPSource,
		"dns_blacklist_file":          cl.parseBlacklistFileDirective(false), // Use directive-specific helper
		"anomaly_threshold":           cl.parseAnomalyThreshold,
		"custom_response":             cl.parseCustomResponse,
		"redact_sensitive_data":       cl.parseRedactSensitiveData,
		"log_scores_block":            cl.parseLogScoresBlock,
		"tor":                         cl.parseTorBlock,
		"log_buffer":                  cl.parseLogBuffer,
		"max_request_body_size":       cl.parseMaxRequestBodySize,
		"max_response_body_size":      cl.parseMaxResponseBodySize,
		"block_oversize_request_body": cl.parseBlockOversizeRequestBody,
		"metrics_allow_from":          cl.parseMetricsAllowFrom,
	}

	for d.Next() {
		for d.NextBlock(0) {
			directive := d.Val()
			handler, exists := directiveHandlers[directive]
			if !exists {
				cl.logger.Warn("Unrecognized WAF directive", zap.String("directive", directive), zap.String("file", d.File()), zap.Int("line", d.Line()))
				return d.Errf("unrecognized directive: %s", directive)
			}
			if err := handler(d, m); err != nil {
				return err // Handler already provides context in error
			}
		}
	}

	if len(m.RuleFiles) == 0 {
		return fmt.Errorf("no rule files specified for WAF")
	}

	cl.logger.Debug("WAF configuration parsed successfully", zap.String("file", d.File()))
	return nil
}

func (cl *ConfigLoader) parseRuleFile(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	ruleFile := d.Val()
	m.RuleFiles = append(m.RuleFiles, ruleFile)

	if m.DashboardEndpoint != "" && !strings.HasPrefix(m.DashboardEndpoint, "/") {
		return d.Err("dashboard path must start with a leading '/'")
	}
	if m.PrometheusEndpoint != "" && !strings.HasPrefix(m.PrometheusEndpoint, "/") {
		return d.Err("prometheus_endpoint must start with a leading '/'")
	}
	if m.MetricsEndpoint != "" && !strings.HasPrefix(m.MetricsEndpoint, "/") {
		return d.Err("metrics_endpoint must start with a leading '/'")
	}

	cl.logger.Info("Loading WAF rule file",
		zap.String("path", ruleFile),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

func (cl *ConfigLoader) parseCustomResponse(d *caddyfile.Dispenser, m *Middleware) error {
	if m.CustomResponses == nil {
		m.CustomResponses = make(map[int]CustomBlockResponse)
	}

	if !d.NextArg() {
		return d.ArgErr()
	}
	statusCode, err := cl.parseStatusCode(d)
	if err != nil {
		return err
	}

	if _, exists := m.CustomResponses[statusCode]; exists {
		return d.Errf("custom_response for status code %d already defined", statusCode)
	}

	resp := CustomBlockResponse{
		StatusCode: statusCode,
		Headers:    make(map[string]string),
	}

	if !d.NextArg() {
		return d.ArgErr()
	}
	contentTypeOrFile := d.Val()

	if d.NextArg() {
		filePath := d.Val()
		content, err := cl.readResponseFromFile(d, filePath)
		if err != nil {
			return err
		}
		resp.Headers["Content-Type"] = contentTypeOrFile
		resp.Body = content
		cl.logger.Debug("Loaded custom response from file",
			zap.Int("status_code", statusCode),
			zap.String("file_path", filePath),
			zap.String("content_type", contentTypeOrFile),
			zap.String("file", d.File()),
			zap.Int("line", d.Line()),
		)
	} else {
		body, err := cl.parseInlineResponseBody(d)
		if err != nil {
			return err
		}
		resp.Headers["Content-Type"] = contentTypeOrFile
		resp.Body = body
		cl.logger.Debug("Loaded inline custom response",
			zap.Int("status_code", statusCode),
			zap.String("content_type", contentTypeOrFile),
			zap.String("body", body),
			zap.String("file", d.File()),
			zap.Int("line", d.Line()),
		)
	}
	m.CustomResponses[statusCode] = resp
	return nil
}

// parseCountryBlockDirective returns a closure to handle block_countries and whitelist_countries directives.
func (cl *ConfigLoader) parseCountryBlockDirective(isBlock bool) func(d *caddyfile.Dispenser, m *Middleware) error {
	return func(d *caddyfile.Dispenser, m *Middleware) error {
		target := &m.CountryBlacklist
		directiveName := "block_countries"
		if !isBlock {
			target = &m.CountryWhitelist
			directiveName = "whitelist_countries"
		}
		target.Enabled = true

		if !d.NextArg() {
			return d.ArgErr()
		}
		target.GeoIPDBPath = d.Val()
		target.CountryList = []string{}

		for d.NextArg() {
			country := strings.ToUpper(d.Val())
			target.CountryList = append(target.CountryList, country)
		}

		cl.logger.Debug("Country list configured",
			zap.String("directive", directiveName),
			zap.Bool("block_mode", isBlock),
			zap.Strings("countries", target.CountryList),
			zap.String("geoip_db_path", target.GeoIPDBPath),
			zap.String("file", d.File()),
			zap.Int("line", d.Line()),
		)
		return nil
	}
}

// parseBlockASNsDirective handles the block_asns directive
func (cl *ConfigLoader) parseBlockASNsDirective(d *caddyfile.Dispenser, m *Middleware) error {
	target := &m.BlockASNs
	target.Enabled = true

	if !d.NextArg() {
		return d.ArgErr()
	}
	target.GeoIPDBPath = d.Val()
	target.BlockedASNs = []string{}

	for d.NextArg() {
		asn := d.Val()
		target.BlockedASNs = append(target.BlockedASNs, asn)
	}

	cl.logger.Debug("ASN block list configured",
		zap.Strings("asns", target.BlockedASNs),
		zap.String("geoip_db_path", target.GeoIPDBPath),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

func (cl *ConfigLoader) parseLogSeverity(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	severity := d.Val()
	validSeverities := []string{"debug", "info", "warn", "error"} // Define valid severities
	isValid := false
	for _, valid := range validSeverities {
		if severity == valid {
			isValid = true
			break
		}
	}
	if !isValid {
		return d.Errf("invalid log_severity value '%s', must be one of: %s", severity, strings.Join(validSeverities, ", "))
	}

	m.LogSeverity = severity
	cl.logger.Debug("Log severity set",
		zap.String("severity", m.LogSeverity),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

// parseBlacklistFileDirective returns a closure to handle ip_blacklist_file and dns_blacklist_file directives.
func (cl *ConfigLoader) parseBlacklistFileDirective(isIP bool) func(d *caddyfile.Dispenser, m *Middleware) error {
	return func(d *caddyfile.Dispenser, m *Middleware) error {
		if !d.NextArg() {
			return d.ArgErr()
		}
		filePath := d.Val()
		directiveName := "dns_blacklist_file"
		if isIP {
			directiveName = "ip_blacklist_file"
		}
		if err := cl.ensureBlacklistFileExists(d, filePath, isIP); err != nil {
			return err
		}
		// Assign the file path to the appropriate field
		if isIP {
			m.IPBlacklistFile = filePath
		} else {
			m.DNSBlacklistFile = filePath
		}
		cl.logger.Info("Blacklist file configured",
			zap.String("directive", directiveName),
			zap.String("path", filePath),
			zap.Bool("is_ip_type", isIP),
		)
		return nil
	}
}

// parseIPBlacklistURL parses the ip_blacklist_url directive: an IP blacklist
// downloaded over HTTPS and refreshed on an interval.
//
//	ip_blacklist_url https://example.com/blacklist.txt {
//		update_interval 1h
//		timeout         30s
//		max_size        10485760
//	}
func (cl *ConfigLoader) parseIPBlacklistURL(d *caddyfile.Dispenser, m *Middleware) error {
	if m.IPBlacklistURL != nil {
		return d.Err("ip_blacklist_url can only be set once")
	}
	var list IPBlacklistURLConfig
	if !d.Args(&list.URL) {
		return d.ArgErr()
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		option := d.Val()
		switch option {
		case "update_interval", "timeout":
			if !d.NextArg() {
				return d.ArgErr()
			}
			duration, err := caddy.ParseDuration(d.Val())
			if err != nil || duration <= 0 {
				return d.Errf("ip_blacklist_url %s must be a positive duration, got %q", option, d.Val())
			}
			if option == "timeout" {
				list.Timeout = caddy.Duration(duration)
			} else {
				list.UpdateInterval = caddy.Duration(duration)
			}
		case "max_size":
			size, err := cl.parseByteSize(d, "ip_blacklist_url max_size")
			if err != nil {
				return err
			}
			list.MaxSize = size
		default:
			return d.Errf("unrecognized ip_blacklist_url option: %s", option)
		}
	}
	m.IPBlacklistURL = &list
	return nil
}

func (cl *ConfigLoader) parseAnomalyThreshold(d *caddyfile.Dispenser, m *Middleware) error {
	threshold, err := cl.parsePositiveInteger(d, "anomaly_threshold")
	if err != nil {
		return err
	}
	m.AnomalyThreshold = threshold
	cl.logger.Debug("Anomaly threshold set", zap.Int("threshold", threshold), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

func (cl *ConfigLoader) parseTorBlock(d *caddyfile.Dispenser, m *Middleware) error {
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		subDirective := d.Val()
		switch subDirective {
		case "enabled":
			enabled, err := cl.parseBool(d, "tor enabled")
			if err != nil {
				return err
			}
			m.Tor.Enabled = enabled
			cl.logger.Debug("Tor blocking enabled", zap.Bool("enabled", m.Tor.Enabled))

		case "tor_ip_blacklist_file":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.Tor.TORIPBlacklistFile = d.Val()
			cl.logger.Debug("Tor IP blacklist file set", zap.String("file_path", m.Tor.TORIPBlacklistFile))

		case "update_interval":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.Tor.UpdateInterval = d.Val()
			cl.logger.Debug("Tor update interval set", zap.String("interval", m.Tor.UpdateInterval))

		case "retry_on_failure":
			retryOnFailure, err := cl.parseBool(d, "tor retry_on_failure")
			if err != nil {
				return err
			}
			m.Tor.RetryOnFailure = retryOnFailure
			cl.logger.Debug("Tor retry on failure set", zap.Bool("retry_on_failure", m.Tor.RetryOnFailure))

		case "retry_interval":
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.Tor.RetryInterval = d.Val()
			cl.logger.Debug("Tor retry interval set", zap.String("interval", m.Tor.RetryInterval))

		default:
			return d.Errf("unrecognized tor subdirective: %s", subDirective)
		}
	}
	return nil
}

func (cl *ConfigLoader) parseLogJSON(d *caddyfile.Dispenser, m *Middleware) error {
	m.LogJSON = true
	cl.logger.Debug("Log JSON enabled", zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

func (cl *ConfigLoader) parseLogScoresBlock(d *caddyfile.Dispenser, m *Middleware) error {
	m.LogScoresBlock = true
	cl.logger.Debug("Log-action rule scores now count toward the block threshold (legacy accumulation)",
		zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseRedactSensitiveData toggles redaction of sensitive values in logs. It is
// on by default; this directive accepts an optional boolean so an operator can
// disable it (`redact_sensitive_data off`) or set it explicitly, mirroring
// geoip_fail_open. A bare directive enables it.
func (cl *ConfigLoader) parseRedactSensitiveData(d *caddyfile.Dispenser, m *Middleware) error {
	value := true
	if d.NextArg() {
		switch strings.ToLower(d.Val()) {
		case "true", "on", "yes", "1":
			value = true
		case "false", "off", "no", "0":
			value = false
		default:
			return d.Errf("invalid redact_sensitive_data value '%s': expected true/false (also accepts on/off, yes/no, 1/0)", d.Val())
		}
	}
	m.RedactSensitiveData = &value
	cl.logger.Debug("Redact sensitive data set", zap.Bool("enabled", value), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseBlockOversizeRequestBody toggles fail-closed handling of request bodies
// larger than max_request_body_size. Off by default (the oversize tail is
// forwarded un-inspected, preserving streaming of large legitimate bodies); on,
// such a request is blocked. Accepts an optional boolean; a bare directive enables it.
func (cl *ConfigLoader) parseBlockOversizeRequestBody(d *caddyfile.Dispenser, m *Middleware) error {
	value := true
	if d.NextArg() {
		switch strings.ToLower(d.Val()) {
		case "true", "on", "yes", "1":
			value = true
		case "false", "off", "no", "0":
			value = false
		default:
			return d.Errf("invalid block_oversize_request_body value '%s': expected true/false (also accepts on/off, yes/no, 1/0)", d.Val())
		}
	}
	m.BlockOversizeRequestBody = value
	cl.logger.Debug("Block oversize request body set", zap.Bool("enabled", value), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseMetricsAllowFrom restricts the dashboard/metrics/prometheus endpoints to
// the given IPs/CIDRs (or the private_ranges token). With no allow-list the
// endpoints carry no built-in restriction and the operator must front them.
func (cl *ConfigLoader) parseMetricsAllowFrom(d *caddyfile.Dispenser, m *Middleware) error {
	entries := d.RemainingArgs()
	if len(entries) == 0 {
		return d.Err("metrics_allow_from requires at least one IP, CIDR range, or the token private_ranges")
	}
	m.MetricsAllowFrom = append(m.MetricsAllowFrom, entries...)
	cl.logger.Debug("Metrics allow-from configured", zap.Strings("entries", entries), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseGeoIPFailOpen enables fail-open GeoIP behaviour. By default a GeoIP
// lookup error (e.g. a missing database with an enabled country/ASN filter)
// blocks the request with 403 (fail-closed); with this directive such a request
// is allowed through instead. It accepts an optional boolean argument
// (`geoip_fail_open` or `geoip_fail_open true|false|on|off`); a bare directive
// enables it. Exposed here because the safety knob was previously reachable
// only through raw JSON (`geoip_fail_open`).
func (cl *ConfigLoader) parseGeoIPFailOpen(d *caddyfile.Dispenser, m *Middleware) error {
	value := true
	if d.NextArg() {
		switch strings.ToLower(d.Val()) {
		case "true", "on", "yes", "1":
			value = true
		case "false", "off", "no", "0":
			value = false
		default:
			return d.Errf("invalid geoip_fail_open value '%s': expected true/false (also accepts on/off, yes/no, 1/0)", d.Val())
		}
	}
	m.GeoIPFailOpen = value
	cl.logger.Debug("GeoIP fail-open set", zap.Bool("fail_open", value), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseByteSize reads a non-negative byte count argument for directiveName.
func (cl *ConfigLoader) parseByteSize(d *caddyfile.Dispenser, directiveName string) (int64, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	valStr := d.Val()
	val, err := strconv.ParseInt(valStr, 10, 64)
	if err != nil {
		return 0, d.Errf("invalid %s value '%s': expected a size in bytes", directiveName, valStr)
	}
	if val < 0 {
		return 0, d.Errf("%s cannot be negative, but got '%d'", directiveName, val)
	}
	return val, nil
}

func (cl *ConfigLoader) parseMaxRequestBodySize(d *caddyfile.Dispenser, m *Middleware) error {
	size, err := cl.parseByteSize(d, "max_request_body_size")
	if err != nil {
		return err
	}
	m.MaxRequestBodySize = size
	cl.logger.Debug("Max request body size set", zap.Int64("bytes", size), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

func (cl *ConfigLoader) parseMaxResponseBodySize(d *caddyfile.Dispenser, m *Middleware) error {
	size, err := cl.parseByteSize(d, "max_response_body_size")
	if err != nil {
		return err
	}
	m.MaxResponseBodySize = size
	cl.logger.Debug("Max response body size set", zap.Int64("bytes", size), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseWhitelistIP parses the whitelist_ip directive.
//
//	whitelist_ip private_ranges 203.0.113.4 198.51.100.0/24
//
// Repeatable; entries accumulate. Values are validated at Provision time by
// buildIPWhitelist, so a typo fails startup rather than silently leaving an
// address unprotected -- or, worse, unexempted.
func (cl *ConfigLoader) parseWhitelistIP(d *caddyfile.Dispenser, m *Middleware) error {
	entries := d.RemainingArgs()
	if len(entries) == 0 {
		return d.Err("whitelist_ip requires at least one IP, CIDR range, or the token private_ranges")
	}
	m.IPWhitelist = append(m.IPWhitelist, entries...)
	cl.logger.Debug("IP whitelist entries added",
		zap.Strings("entries", entries),
		zap.String("file", d.File()),
		zap.Int("line", d.Line()),
	)
	return nil
}

// parseWhitelistFile parses the whitelist_file directive: a file of IP/CIDR
// entries (one per line, # comments allowed) exempt from the IP-reputation
// checks, hot-reloaded on change -- the whitelist counterpart to
// ip_blacklist_file.
//
//	whitelist_file /etc/caddy/allowlist.txt
//
// The file need not exist at startup: a missing file is skipped with a warning
// and picked up when it appears (the watcher follows the directory), so a feed
// that writes the list later works. Malformed lines in the file are skipped
// with a warning rather than failing the load.
func (cl *ConfigLoader) parseWhitelistFile(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.IPWhitelistFile = d.Val()
	cl.logger.Info("IP whitelist file configured", zap.String("path", m.IPWhitelistFile))
	return nil
}

// parseTrustedProxies parses the trusted_proxies directive: the trust boundary
// for X-Forwarded-For. Accepts bare IPs, CIDR ranges, or the token
// private_ranges; repeatable. Validated at Provision time.
//
//	trusted_proxies private_ranges 173.245.48.0/20
func (cl *ConfigLoader) parseTrustedProxies(d *caddyfile.Dispenser, m *Middleware) error {
	entries := d.RemainingArgs()
	if len(entries) == 0 {
		return d.Err("trusted_proxies requires at least one IP, CIDR range, or the token private_ranges")
	}
	m.TrustedProxies = append(m.TrustedProxies, entries...)
	cl.logger.Debug("Trusted proxies added", zap.Strings("entries", entries))
	return nil
}

// parseClientIPHeader parses the client_ip_header directive, naming a
// single-IP header (e.g. CF-Connecting-IP, True-Client-IP, X-Real-IP) consulted
// for the client IP once the peer is a trusted proxy.
func (cl *ConfigLoader) parseClientIPHeader(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	m.ClientIPHeader = d.Val()
	cl.logger.Debug("Client IP header set", zap.String("header", m.ClientIPHeader))
	return nil
}

// parseClientIPSource parses the client_ip_source directive: "waf" resolves
// the client IP with the WAF's own trusted_proxies, "caddy" takes the client IP
// Caddy's server already resolved.
func (cl *ConfigLoader) parseClientIPSource(d *caddyfile.Dispenser, m *Middleware) error {
	if !d.NextArg() {
		return d.ArgErr()
	}
	v := d.Val()
	if v != clientIPSourceWAF && v != clientIPSourceCaddy {
		return d.Errf("client_ip_source must be %q or %q, got %q", clientIPSourceWAF, clientIPSourceCaddy, v)
	}
	m.ClientIPSource = v
	cl.logger.Debug("Client IP source set", zap.String("source", v))
	return nil
}

func (cl *ConfigLoader) parseLogBuffer(d *caddyfile.Dispenser, m *Middleware) error {
	buffer, err := cl.parsePositiveInteger(d, "log_buffer")
	if err != nil {
		return err
	}
	m.LogBuffer = buffer
	cl.logger.Debug("Log buffer size set", zap.Int("size", buffer), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// parseGeoIPCacheSize parses `geoip_cache_size <positive int>`: how many
// client addresses the GeoIP country cache keeps.
func (cl *ConfigLoader) parseGeoIPCacheSize(d *caddyfile.Dispenser, m *Middleware) error {
	size, err := cl.parsePositiveInteger(d, "geoip_cache_size")
	if err != nil {
		return err
	}
	m.GeoIPCacheSize = size
	cl.logger.Debug("GeoIP cache size set", zap.Int("size", size), zap.String("file", d.File()), zap.Int("line", d.Line()))
	return nil
}

// --- Helper Functions ---

// parsePositiveInteger parses a directive argument as a positive integer.
func (cl *ConfigLoader) parsePositiveInteger(d *caddyfile.Dispenser, directiveName string) (int, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	valStr := d.Val()
	val, err := strconv.Atoi(valStr)
	if err != nil {
		return 0, d.Errf("invalid %s value '%s': %v", directiveName, valStr, err)
	}
	if val <= 0 {
		return 0, d.Errf("%s must be a positive integer, but got '%d'", directiveName, val)
	}
	return val, nil
}

// parseDuration parses a directive argument as a time duration.
func (cl *ConfigLoader) parseDuration(d *caddyfile.Dispenser, directiveName string) (time.Duration, error) {
	if !d.NextArg() {
		return 0, d.ArgErr()
	}
	durationStr := d.Val()
	duration, err := time.ParseDuration(durationStr)
	if err != nil {
		return 0, d.Errf("invalid %s value '%s': %v", directiveName, durationStr, err)
	}
	return duration, nil
}

// parseBool parses a directive argument as a boolean.
func (cl *ConfigLoader) parseBool(d *caddyfile.Dispenser, directiveName string) (bool, error) {
	if !d.NextArg() {
		return false, d.ArgErr()
	}
	boolStr := d.Val()
	val, err := strconv.ParseBool(boolStr)
	if err != nil {
		return false, d.Errf("invalid %s value '%s': %v, must be 'true' or 'false'", directiveName, boolStr, err)
	}
	return val, nil
}

// parseStatusCode parses a directive argument as an HTTP status code.
func (cl *ConfigLoader) parseStatusCode(d *caddyfile.Dispenser) (int, error) {
	statusCodeStr := d.Val()
	statusCode, err := strconv.Atoi(statusCodeStr)
	if err != nil {
		return 0, d.Errf("invalid status code '%s': %v", statusCodeStr, err)
	}
	if statusCode < 100 || statusCode > 599 {
		return 0, d.Errf("status code '%d' out of range, must be between 100 and 599", statusCode)
	}
	return statusCode, nil
}

// readResponseFromFile reads custom response body from file.
func (cl *ConfigLoader) readResponseFromFile(d *caddyfile.Dispenser, filePath string) (string, error) {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return "", d.Errf("could not read custom response file '%s': %v", filePath, err)
	}
	return string(content), nil
}

// parseInlineResponseBody parses inline custom response body.
func (cl *ConfigLoader) parseInlineResponseBody(d *caddyfile.Dispenser) (string, error) {
	remaining := d.RemainingArgs()
	if len(remaining) == 0 {
		return "", d.Err("missing custom response body")
	}
	return strings.Join(remaining, " "), nil
}

// ensureBlacklistFileExists checks if blacklist file exists and creates it if not.
func (cl *ConfigLoader) ensureBlacklistFileExists(d *caddyfile.Dispenser, filePath string, isIP bool) error {
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		file, err := os.Create(filePath)
		if err != nil {
			fileType := "DNS"
			if isIP {
				fileType = "IP"
			}
			return d.Errf("could not create %s blacklist file '%s': %v", fileType, filePath, err)
		}
		file.Close()
		fileType := "DNS"
		if isIP {
			fileType = "IP"
		}
		cl.logger.Warn("%s blacklist file does not exist, created an empty file", zap.String("type", fileType), zap.String("path", filePath))
	} else if err != nil {
		fileType := "DNS"
		if isIP {
			fileType = "IP"
		}
		return d.Errf("could not access %s blacklist file '%s': %v", fileType, filePath, err)
	}
	return nil
}
