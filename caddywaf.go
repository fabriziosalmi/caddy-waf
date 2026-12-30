// Package caddywaf implements a Web Application Firewall (WAF) middleware for Caddy.
//
// This package provides comprehensive security features including:
//   - Regex-based filtering for URLs, data, and headers
//   - IP and DNS blacklisting capabilities
//   - Geographic access control
//   - Rate limiting
//   - Anomaly detection and scoring
//   - Multi-phase request inspection
//   - Real-time metrics and monitoring
//
// The WAF integrates seamlessly with Caddy as an HTTP handler middleware
// and can be configured via Caddyfile or JSON configuration.
//
// Module ID: http.handlers.waf
package caddywaf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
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
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// ==================== Constants and Globals ====================

var (
	_ caddy.Module                = (*Middleware)(nil) // <-- AGGIUNGI QUESTA RIGA!
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddy.CleanerUpper          = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil) // Assicurati che anche questa sia presente se hai un metodo Validate()
)

// ModuleVersion is injected at release build time via
//
//	-ldflags "-X 'github.com/fabriziosalmi/caddy-waf.ModuleVersion=<tag>'"
//
// (see .github/workflows/release.yml). It is empty for ordinary/dev builds. It
// lives in this package so the -X path resolves to a real string variable
// instead of being silently dropped by the linker.
var ModuleVersion string

// wafVersionDefault is the last-resort version, used only when neither
// ModuleVersion nor the Go build info carries one (a local `=./` build, a
// test binary). Keep it a plain, single-line string literal: the docs config
// (docs/.vitepress/config.mts) scrapes this constant from the source, so a
// computed value would break the docs build. Bump it with every release.
const wafVersionDefault = "v0.4.23"

// wafVersion is the version the WAF reports in logs, metrics and build_info.
// See resolveVersion (version.go) for the precedence.
var wafVersion = resolveVersion(ModuleVersion, readBuildInfo)

// defaultAnomalyThreshold is the single source of truth for the cumulative
// anomaly score at which a request is blocked when the operator does not set
// anomaly_threshold. Both the Caddyfile adapter (config.go) and the JSON
// Provision fallback (below) use it, so the two configuration sources cannot
// silently diverge (they previously defaulted to 5 and 20 respectively).
const defaultAnomalyThreshold = 5

// ==================== Initialization and Setup ====================

// Use new(Middleware) rather than &Middleware{} here. Caddy's package registry
// scans this call with a simple static analyzer that only accepts a composite
// literal or new(); an &-prefixed literal parses as an ast.UnaryExpr and makes
// registration fail with "unable to scan modules in package". The two forms are
// otherwise identical -- both allocate a zeroed Middleware and yield a pointer.
func init() {
	caddy.RegisterModule(new(Middleware)) // Register the module with Caddy
	httpcaddyfile.RegisterHandlerDirective("waf", parseCaddyfile)
}

func (*Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.waf",
		New: func() caddy.Module { return new(Middleware) },
	}
}

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	logger := zap.L().Named("caddyfile_parser")
	logger.Info("Starting to parse Caddyfile", zap.String("file", h.Dispenser.File()))

	var m Middleware
	err := m.UnmarshalCaddyfile(h.Dispenser)
	if err != nil {
		return nil, fmt.Errorf("caddyfile parse error: %w", err)
	}

	logger.Info("Successfully parsed Caddyfile", zap.String("file", h.Dispenser.File()))
	return &m, nil
}

// ==================== Middleware Lifecycle Methods ====================

func (m *Middleware) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger(m)
	m.ruleCache = NewRuleCache()   // Initialize RuleCache
	m.Rules = make(map[int][]Rule) // Initialize Rules map to prevent nil pointer panic
	m.ipBlacklist = iptrie.NewTrie()

	// Normalise the dashboard path so a configured trailing slash ("/waf/") does
	// not desync the injected base path from request matching (#170).
	if m.DashboardEndpoint != "" {
		m.DashboardEndpoint = "/" + strings.Trim(m.DashboardEndpoint, "/")
	}

	// Set default log severity if not provided
	if m.LogSeverity == "" {
		m.LogSeverity = "info"
	}

	// Set default log file path if not provided
	if m.LogFilePath == "" {
		m.LogFilePath = "log.json"
	}

	// Parse log severity level
	var logLevel zapcore.Level
	switch strings.ToLower(m.LogSeverity) {
	case "debug":
		logLevel = zapcore.DebugLevel
	case "warn":
		logLevel = zapcore.WarnLevel
	case "error":
		logLevel = zapcore.ErrorLevel
	default:
		logLevel = zapcore.InfoLevel
	}

	// Configure console logging
	consoleCfg := zap.NewProductionConfig()
	consoleCfg.EncoderConfig.EncodeTime = caddyTimeEncoder
	consoleCfg.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	consoleEncoder := zapcore.NewConsoleEncoder(consoleCfg.EncoderConfig)
	consoleSync := zapcore.AddSync(os.Stdout)

	// Configure file logging
	fileCfg := zap.NewProductionConfig()
	fileCfg.EncoderConfig.EncodeTime = caddyTimeEncoder
	fileCfg.EncoderConfig.EncodeLevel = zapcore.CapitalLevelEncoder
	fileEncoder := zapcore.NewJSONEncoder(fileCfg.EncoderConfig)

	// A log file that cannot be opened must only cost the file copy of the log.
	// Provisioning used to return here, before the rules, blacklists, rate
	// limiter and GeoIP were set up, so Caddy started with a WAF that blocked
	// nothing; the default relative path makes that the normal case for a
	// service user without a writable working directory.
	consoleCore := zapcore.NewCore(consoleEncoder, consoleSync, logLevel)
	fileSync, err := os.OpenFile(m.LogFilePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		m.logger = zap.New(consoleCore)
		m.logger.Error("Failed to open log file; the WAF stays active and logs to the console only",
			zap.String("path", m.LogFilePath), zap.Error(err))
	} else {
		m.logFile = fileSync
		m.logger = zap.New(zapcore.NewTee(
			consoleCore,
			zapcore.NewCore(fileEncoder, zapcore.AddSync(fileSync), logLevel),
		))
	}
	m.logger.Info("Provisioning WAF middleware",
		zap.String("log_level", m.LogSeverity),
		zap.String("log_path", m.LogFilePath),
		zap.Bool("log_json", m.LogJSON),
		zap.Int("anomaly_threshold", m.AnomalyThreshold),
	)

	// ADDED: Set default anomaly threshold if not provided or invalid
	if m.AnomalyThreshold <= 0 {
		m.AnomalyThreshold = defaultAnomalyThreshold // shared with the Caddyfile default so JSON and Caddyfile configs agree
		m.logger.Info("Using default anomaly threshold", zap.Int("anomaly_threshold", m.AnomalyThreshold))
	} else {
		m.logger.Info("Using configured anomaly threshold", zap.Int("anomaly_threshold", m.AnomalyThreshold))
	}

	// Start the asynchronous logging worker
	m.StartLogWorker()

	// Provision Tor blocking
	if err := m.Tor.Provision(ctx); err != nil {
		return err
	}

	// Initialize rule hits map
	m.ruleHits = sync.Map{}

	// Log the current version of the middleware
	m.logVersion()

	// Start file watchers for rule files and blacklist files. Each watcher
	// goroutine is bound to this module instance via m.watcherStop and torn down
	// in Shutdown (m.watcherWG), so a Caddy reload does not leak the old module's
	// watchers or their inotify handles.
	m.watcherStop = make(chan struct{})
	m.startFileWatcher(m.RuleFiles)
	m.startFileWatcher([]string{m.IPBlacklistFile, m.DNSBlacklistFile, m.IPWhitelistFile})

	// Configure rate limiting
	if m.RateLimit.Requests > 0 {
		if m.RateLimit.Window <= 0 || m.RateLimit.CleanupInterval <= 0 {
			return fmt.Errorf("invalid rate limit configuration: requests, window, and cleanup_interval must be greater than zero")
		}
		m.logger.Info("Rate limit configuration",
			zap.Int("requests", m.RateLimit.Requests),
			zap.Duration("window", m.RateLimit.Window),
			zap.Duration("cleanup_interval", m.RateLimit.CleanupInterval),
			zap.Strings("paths", m.RateLimit.Paths),
			zap.Bool("match_all_paths", m.RateLimit.MatchAllPaths),
		)
		var err error
		m.rateLimiter, err = NewRateLimiter(m.RateLimit)
		if err != nil {
			return fmt.Errorf("failed to create rate limiter: %w", err)
		}
		m.rateLimiter.startCleanup()
	} else {
		m.logger.Info("Rate limiting is disabled")
	}

	// Initialize GeoIP stats
	m.geoIPStats = make(map[string]int64)

	// Observability state for the dashboard (#143 M1).
	m.provisionTime = time.Now()
	m.topIPsBlocked = make(map[string]int64)
	m.blockedByReason = make(map[string]int64)

	// Configure GeoIP-based country blacklisting/whitelisting
	if m.CountryBlacklist.Enabled || m.CountryWhitelist.Enabled {
		geoIPPath := m.CountryBlacklist.GeoIPDBPath
		if m.CountryWhitelist.Enabled && m.CountryWhitelist.GeoIPDBPath != "" {
			geoIPPath = m.CountryWhitelist.GeoIPDBPath
		}

		// A country filter without its database cannot work, and a request
		// whose lookup fails is answered 403 (internal_error): starting anyway
		// would block every request while the log said the filter was off.
		reader, err := maxminddb.Open(geoIPPath)
		if err != nil {
			return fmt.Errorf("country filter needs the GeoIP country database %q: %w", geoIPPath, err)
		}
		m.logger.Info("GeoIP database loaded successfully", zap.String("path", geoIPPath))
		if m.CountryBlacklist.Enabled {
			m.CountryBlacklist.geoIP = reader
		}
		if m.CountryWhitelist.Enabled {
			m.CountryWhitelist.geoIP = reader
		}
	}

	// Configure ASN blocking
	if m.BlockASNs.Enabled {
		// Same reasoning as the country filter: fail at start, not per request.
		reader, err := maxminddb.Open(m.BlockASNs.GeoIPDBPath)
		if err != nil {
			return fmt.Errorf("block_asns needs the GeoIP ASN database %q: %w", m.BlockASNs.GeoIPDBPath, err)
		}
		m.logger.Info("ASN GeoIP database loaded successfully", zap.String("path", m.BlockASNs.GeoIPDBPath))
		m.BlockASNs.geoIP = reader
	}

	// Initialize config and blacklist loaders
	m.configLoader = NewConfigLoader(m.logger)
	m.blacklistLoader = NewBlacklistLoader(m.logger)
	m.geoIPHandler = NewGeoIPHandler(m.logger)
	m.requestValueExtractor = NewRequestValueExtractor(m.logger, m.redactEnabled(), m.MaxRequestBodySize)

	// Configure GeoIP handler
	m.geoIPHandler.WithGeoIPCache(m.GeoIPCacheSize)
	m.geoIPHandler.WithGeoIPLookupFallbackBehavior(m.geoIPLookupFallbackBehavior)

	// Initialize TorConfig with default values if not set
	if m.Tor.TORIPBlacklistFile == "" {
		m.Tor.TORIPBlacklistFile = "tor_blacklist.txt"
	}
	if m.Tor.UpdateInterval == "" {
		m.Tor.UpdateInterval = "24h"
	}
	if m.Tor.RetryInterval == "" {
		m.Tor.RetryInterval = "5m"
	}

	// Load IP blacklist
	if m.IPBlacklistFile != "" {
		m.ipBlacklist = iptrie.NewTrie()
		err = m.loadIPBlacklist(m.IPBlacklistFile, m.ipBlacklist)
		if err != nil {
			return fmt.Errorf("failed to load IP blacklist: %w", err)
		}
	}

	// Start the updates of the IP blacklist that comes from a URL
	if m.IPBlacklistURL != nil {
		if err := m.IPBlacklistURL.start(m.logger, func(list *iptrie.Trie) {
			m.mu.Lock()
			m.urlIPBlacklist = list
			m.mu.Unlock()
		}); err != nil {
			return err
		}
	}

	// Build the IP whitelist from inline entries and/or the whitelist file.
	if len(m.IPWhitelist) > 0 || m.IPWhitelistFile != "" {
		if err := m.rebuildIPWhitelist(); err != nil {
			return err
		}

		// Warn loudly when private ranges are exempt. The whitelist matches on
		// the peer address, which is correct when caddy-waf is the edge but
		// means the peer is the *proxy* when it is not -- and a proxy on
		// localhost or a private network would exempt every request passing
		// through it, silently turning these controls off.
		for _, entry := range m.IPWhitelist {
			if strings.EqualFold(strings.TrimSpace(entry), PrivateRangesToken) {
				m.logger.Warn("whitelist_ip includes private_ranges: requests whose PEER address is private are exempt from the IP blacklist, country filter and ASN filter. This is only what you want if caddy-waf is the edge. Behind another proxy the peer is that proxy, which would exempt all traffic.")
				break
			}
		}
	}

	// Build the trusted-proxy set: the trust boundary for X-Forwarded-For.
	if len(m.TrustedProxies) > 0 {
		trie, expanded, err := buildIPTrie(m.TrustedProxies, "trusted_proxies")
		if err != nil {
			return err
		}
		m.trustedProxies = trie
		m.logger.Info("Trusted proxies configured",
			zap.Int("entries", len(expanded)),
			zap.String("client_ip_header", m.ClientIPHeader))
	}

	// Build the optional allow-list for the internal dashboard/metrics/prometheus
	// endpoints. When set, only these client IPs/CIDRs may reach those endpoints;
	// unset means no built-in restriction (the operator must front them).
	if len(m.MetricsAllowFrom) > 0 {
		trie, expanded, err := buildIPTrie(m.MetricsAllowFrom, "metrics_allow_from")
		if err != nil {
			return err
		}
		m.metricsAllowTrie = trie
		m.logger.Info("Metrics/dashboard endpoints restricted", zap.Int("allow_entries", len(expanded)))
	}

	// Load DNS blacklist
	if m.DNSBlacklistFile != "" {
		m.dnsBlacklist = make(map[string]struct{})
		err = m.loadDNSBlacklist(m.DNSBlacklistFile, m.dnsBlacklist)
		if err != nil {
			return fmt.Errorf("failed to load DNS blacklist: %w", err)
		}
	}

	// Load WAF rules - calling the new external loadRules function
	if len(m.RuleFiles) > 0 { // Modified condition to check for rule files before loading
		if err := m.loadRules(m.RuleFiles); err != nil {
			return fmt.Errorf("failed to load rules: %w", err)
		}
	} else {
		m.logger.Warn("No rule files specified, WAF will run without rules.") // Log a warning instead of error
	}

	m.logger.Info("WAF middleware provisioned successfully")
	return nil
}

// Cleanup is what Caddy calls when it unloads the module: on every config
// reload, at shutdown, and after a Provision or Validate that failed. Without it
// Shutdown never ran inside Caddy, so each reload left the old instance's log
// file open and its file watchers, log worker, rate limiter cleanup and Tor
// updates running.
func (m *Middleware) Cleanup() error {
	return m.Shutdown(context.Background())
}

// Shutdown releases what Provision set up. It may run on a module whose
// Provision stopped halfway, and more than once.
// releaseLoadedData drops the rules, the IP lists, the DNS blacklist and the
// regex cache, so an unloaded instance that something still references no
// longer holds them. With reverse_proxy stream_close_delay, a WebSocket opened
// through the old config keeps the old route, and with it this module,
// reachable until the stream closes: each such stream kept a full copy of the
// lists in memory (#286). The release waits for the phase evaluations in
// progress; a later one refuses the request instead of passing it unchecked
// (see handlePhase).
func (m *Middleware) releaseLoadedData() {
	m.releaseMu.Lock()
	defer m.releaseMu.Unlock()
	m.released = true
	m.mu.Lock()
	m.Rules = nil
	m.ipBlacklist = nil
	m.urlIPBlacklist = nil
	m.ipWhitelist = nil
	m.dnsBlacklist = nil
	m.ruleCache = NewRuleCache()
	m.mu.Unlock()
}

func (m *Middleware) Shutdown(ctx context.Context) error {
	if m.logger == nil {
		m.logger = zap.NewNop()
	}
	m.logger.Info("Starting WAF middleware shutdown procedures")
	m.isShuttingDown = true

	// Stop the file watchers started in Provision and wait for them to exit, so a
	// reload does not leave the old module's watcher goroutines (and their inotify
	// handles) running against stale files.
	if m.watcherStop != nil {
		close(m.watcherStop)
		m.watcherWG.Wait()
		m.watcherStop = nil
	}

	// Stop the Tor exit node updates
	m.Tor.stopUpdates()

	// Stop the updates of the IP blacklist from its URL
	m.IPBlacklistURL.stop()

	// Stop the rate limiter cleanup
	if m.rateLimiter != nil {
		m.logger.Debug("Signaling rate limiter cleanup to stop...")
		m.rateLimiter.signalStopCleanup()
		m.logger.Debug("Rate limiter cleanup signaled.")
	} else {
		m.logger.Debug("Rate limiter is nil, no cleanup signaling needed.")
	}

	// Nothing can swap the loaded data any more: release it.
	m.releaseLoadedData()

	// Stop the asynchronous logging worker
	m.logger.Debug("Stopping logging worker...")
	m.StopLogWorker()
	m.logger.Debug("Logging worker stopped.")

	var firstError error

	// Close GeoIP databases
	if m.CountryBlacklist.geoIP != nil {
		m.logger.Debug("Closing country blacklist GeoIP database...")
		if err := m.CountryBlacklist.geoIP.Close(); err != nil {
			m.logger.Error("Error encountered while closing country blacklist GeoIP database", zap.Error(err))
			firstError = fmt.Errorf("error closing country blacklist GeoIP: %w", err)
		} else {
			m.logger.Debug("Country blacklist GeoIP database closed successfully.")
		}
		m.CountryBlacklist.geoIP = nil
	} else {
		m.logger.Debug("Country blacklist GeoIP database was not open, skipping close.")
	}

	if m.CountryWhitelist.geoIP != nil {
		m.logger.Debug("Closing country whitelist GeoIP database...")
		if err := m.CountryWhitelist.geoIP.Close(); err != nil {
			m.logger.Error("Error encountered while closing country whitelist GeoIP database", zap.Error(err))
			if firstError == nil {
				firstError = fmt.Errorf("error closing country whitelist GeoIP: %w", err)
			}
		} else {
			m.logger.Debug("Country whitelist GeoIP database closed successfully.")
		}
		m.CountryWhitelist.geoIP = nil
	} else {
		m.logger.Debug("Country whitelist GeoIP database was not open, skipping close.")
	}

	if m.BlockASNs.geoIP != nil {
		m.logger.Debug("Closing ASN GeoIP database...")
		if err := m.BlockASNs.geoIP.Close(); err != nil {
			m.logger.Error("Error encountered while closing ASN GeoIP database", zap.Error(err))
			if firstError == nil {
				firstError = fmt.Errorf("error closing ASN GeoIP: %w", err)
			}
		} else {
			m.logger.Debug("ASN GeoIP database closed successfully.")
		}
		m.BlockASNs.geoIP = nil
	}

	// Log rule hit statistics
	m.logger.Info("Rule Hit Statistics:")
	m.ruleHits.Range(func(key, value interface{}) bool {
		ruleID, ok := key.(RuleID)
		if !ok {
			m.logger.Error("Invalid type for rule ID in ruleHits map", zap.Any("key", key))
			return true
		}

		atomicCounter, ok := value.(*atomic.Int64)
		if !ok {
			m.logger.Error("Invalid type for hit count in ruleHits map", zap.Any("value", value))
			return true
		}
		hitCount := atomicCounter.Load()

		m.logger.Debug("Rule Hit",
			zap.String("rule_id", string(ruleID)),
			zap.Int64("hits", hitCount),
		)
		return true
	})

	m.logger.Info("WAF middleware shutdown procedures completed")

	// Close the log file last, after the final lines above reached it.
	if m.logFile != nil {
		_ = m.logger.Sync()
		if err := m.logFile.Close(); err != nil && firstError == nil {
			firstError = fmt.Errorf("error closing log file: %w", err)
		}
		m.logFile = nil
	}
	return firstError
}

// ==================== Helper Functions ====================

func (m *Middleware) logVersion() {
	// Updated to use wafVersion constant
	m.logger.Info("WAF middleware version", zap.String("version", wafVersion))
}

// redactEnabled resolves the RedactSensitiveData pointer: redaction is ON when
// the operator did not set it (nil) or set it true, and only OFF when explicitly
// disabled. Keeping the default in one place means the Caddyfile and JSON sources
// cannot diverge (they both default ON).
func (m *Middleware) redactEnabled() bool {
	return m.RedactSensitiveData == nil || *m.RedactSensitiveData
}

// countLoadedRules returns the total number of rules currently loaded across all
// phases. It backs the rules_loaded metric (JSON and Prometheus) so operators
// can alert on rules_loaded == 0 -- an inert WAF, otherwise indistinguishable
// from clean traffic in the other counters.
func (m *Middleware) countLoadedRules() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, rs := range m.Rules {
		n += len(rs)
	}
	return n
}

// internalEndpointAllowed reports whether the request may reach the built-in
// dashboard/metrics/prometheus endpoints. When metrics_allow_from is unset
// (metricsAllowTrie == nil) it returns true and the endpoints behave as before
// (the operator must front them). When set, only clients whose resolved IP is in
// the allow-list are served; others fall through to normal handling, hiding the
// telemetry rather than exposing it.
func (m *Middleware) internalEndpointAllowed(r *http.Request) bool {
	if m.metricsAllowTrie == nil {
		return true
	}
	ip := m.clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return m.metricsAllowTrie.Contains(addr)
}

// isRuleFile reports whether path is one of the configured rule files, so the
// watcher can pick ReloadRules vs ReloadConfig by identity rather than by a
// "rule" substring match (which would misroute a blacklist/whitelist file whose
// path happens to contain "rule").
func (m *Middleware) isRuleFile(path string) bool {
	clean := filepath.Clean(path)
	for _, rf := range m.RuleFiles {
		if filepath.Clean(rf) == clean {
			return true
		}
	}
	return false
}

func (m *Middleware) startFileWatcher(filePaths []string) {
	for _, path := range filePaths {
		if strings.TrimSpace(path) == "" {
			continue // unset optional file (e.g. no whitelist_file configured)
		}
		// Watch the parent directory, so the target file need not exist yet: a
		// file created after start (a feed that writes the whitelist/blacklist
		// later) is picked up via its Create event. Only the directory must
		// exist now.
		if _, err := os.Stat(filepath.Dir(path)); err != nil {
			m.logger.Warn("Skipping file watch, directory does not exist",
				zap.String("file", path), zap.String("dir", filepath.Dir(path)), zap.Error(err),
			)
			continue
		}

		m.watcherWG.Add(1)
		go func(file string) {
			defer m.watcherWG.Done()
			watcher, err := fsnotify.NewWatcher()
			if err != nil {
				m.logger.Error("Failed to start file watcher", zap.Error(err))
				return
			}
			defer watcher.Close()

			// Watch the parent directory, not the file inode. An atomic update
			// (write a temp file, then os.Rename it over the target -- the standard
			// pattern for blocklist/rule refreshes) replaces the target's inode. A
			// watch on the file itself only ever sees Rename/Remove on the now-dead
			// old inode, never fires for the replacement, and is left permanently
			// deaf. Watching the directory and filtering by basename survives the
			// swap with no re-arming, because the directory inode is stable.
			dir := filepath.Dir(file)
			base := filepath.Base(file)
			retried, err := m.watchDir(watcher, dir, file)
			if err != nil {
				m.logger.Error("Failed to watch directory", zap.String("dir", dir), zap.String("file", file), zap.Error(err))
				return
			}
			// A change made while Add was being retried sent no event, so the
			// file is read once now.
			if _, err := os.Stat(file); retried && err == nil {
				m.reloadWatchedFile(file, "watch retried")
			}

			for {
				select {
				case <-m.watcherStop:
					// Module is shutting down; the deferred watcher.Close() runs on return.
					return
				case event, ok := <-watcher.Events:
					if !ok {
						return
					}
					// Only react to events for the file we track, not its
					// siblings -- e.g. the temp file an atomic write creates and
					// then renames away during the swap, whose Create/Write/Rename
					// events all carry a different basename.
					if filepath.Base(event.Name) != base {
						continue
					}
					// A plain edit emits Write; an atomic rename-into-place emits
					// Create (inotify IN_MOVED_TO) and sometimes Rename for the
					// target name. Any of the three means the contents changed and we
					// must reload. A bare Remove (deletion, no replacement) is ignored.
					if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
						continue
					}
					m.reloadWatchedFile(file, event.Op.String())
				case err, ok := <-watcher.Errors:
					if !ok {
						return
					}
					m.logger.Error("File watcher error", zap.Error(err))
				}
			}
		}(path)
	}
}

// watchAddAttempts bounds how often watchDir tries to add a directory whose
// listing changed under it; watchAddRetryDelay is the pause between tries.
const (
	watchAddAttempts   = 10
	watchAddRetryDelay = 20 * time.Millisecond
)

// watchDir adds dir, which holds file, to the watcher and reports whether it
// had to try again. On macOS and the BSDs fsnotify uses kqueue, whose Add lists
// the directory, then opens and watches every entry. An atomic write during
// that scan breaks it in two ways:
//   - the temp file disappears between the listing and its stat, and Add fails
//     with "no such file or directory" for the whole directory;
//   - file is replaced between its open and its watch, and the watch stays on
//     the replaced file, which never fires again, while the name counts as
//     known, so the replacement is never reported either.
//
// Either way the file was not reloaded again until Caddy restarted. Add is
// tried again while the directory exists, and the directory is watched afresh
// when file is not the same file after Add as before it.
func (m *Middleware) watchDir(watcher *fsnotify.Watcher, dir, file string) (bool, error) {
	add := watcher.Add
	if m.addWatch != nil {
		add = func(d string) error { return m.addWatch(watcher, d) }
	}
	for attempt := 1; ; attempt++ {
		before, _ := os.Stat(file)
		err := add(dir)
		if err == nil {
			after, _ := os.Stat(file)
			if sameFileOrAbsent(before, after) || attempt == watchAddAttempts {
				return attempt > 1, nil
			}
			m.logger.Debug("Watched file was replaced while its directory was being added; watching it afresh",
				zap.String("file", file), zap.Int("attempt", attempt))
			_ = watcher.Remove(dir)
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) || attempt == watchAddAttempts {
			return attempt > 1, err
		}
		if _, statErr := os.Stat(dir); statErr != nil {
			return attempt > 1, err
		}
		m.logger.Debug("Watching directory failed, an entry vanished; trying again",
			zap.String("dir", dir), zap.Int("attempt", attempt), zap.Error(err))
		select {
		case <-m.watcherStop:
			return attempt > 1, err
		case <-time.After(watchAddRetryDelay):
		}
	}
}

// sameFileOrAbsent reports whether two stats of a path name the same file, or
// both found nothing.
func sameFileOrAbsent(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b)
}

// reloadWatchedFile reloads what file feeds: the rules for a rule file,
// otherwise the blacklists, the whitelist and the rules.
func (m *Middleware) reloadWatchedFile(file, op string) {
	m.logger.Info("Detected configuration change. Reloading...",
		zap.String("file", file), zap.String("op", op))
	if m.isRuleFile(file) {
		if err := m.ReloadRules(); err != nil {
			m.logger.Error("Failed to reload rules after change", zap.String("file", file), zap.Error(err))
		} else {
			m.logger.Info("Rules reloaded successfully", zap.String("file", file))
		}
		return
	}
	if err := m.ReloadConfig(); err != nil {
		m.logger.Error("Failed to reload config after change", zap.Error(err))
	} else {
		m.logger.Info("Configuration reloaded successfully")
	}
}

// ReloadRules re-reads the rule files. It is called by the file watcher when a
// path containing "rule" changes, which is the primary hot-reload case.
//
// It must NOT take m.mu: loadRules takes it, and Go's RWMutex is not
// reentrant, so an outer lock self-deadlocked the goroutine while it still
// owned the write lock -- wedging every later request on the RLock in the
// request path. Same defect as the one fixed in ReloadConfig; this branch was
// missed there and is covered by TestReloadRulesDoesNotDeadlock.
func (m *Middleware) ReloadRules() error {
	m.logger.Info("Reloading WAF rules")
	// Call the external loadRules function
	if err := m.loadRules(m.RuleFiles); err != nil {
		m.logger.Error("Failed to reload rules", zap.Error(err))
		return fmt.Errorf("failed to reload rules: %v", err)
	}

	m.logger.Info("WAF rules reloaded successfully")
	return nil
}

// ReloadConfig rebuilds the blacklists and rule set from disk. It is called by
// the file watcher when a blacklist file changes.
//
// The new structures are built off to the side and only swapped in under the
// lock, and m.mu is never held across a call that takes it again. Holding it
// across loadRules used to deadlock the goroutine on Go's non-reentrant
// RWMutex while it still owned the write lock, so every later request blocked
// forever on the RLock in isDNSBlacklisted -- one edit to a blacklist file was
// enough to wedge the whole server.
func (m *Middleware) ReloadConfig() error {
	m.logger.Info("Reloading WAF configuration")

	if m.IPBlacklistFile != "" {
		newIPBlacklist := iptrie.NewTrie()
		if err := m.loadIPBlacklist(m.IPBlacklistFile, newIPBlacklist); err != nil {
			m.logger.Error("Failed to reload IP blacklist", zap.String("file", m.IPBlacklistFile), zap.Error(err))
			return fmt.Errorf("failed to reload IP blacklist: %v", err)
		}
		m.mu.Lock()
		m.ipBlacklist = newIPBlacklist
		m.mu.Unlock()
	}

	if m.DNSBlacklistFile != "" {
		newDNSBlacklist := make(map[string]struct{})
		if err := m.loadDNSBlacklist(m.DNSBlacklistFile, newDNSBlacklist); err != nil {
			m.logger.Error("Failed to reload DNS blacklist", zap.String("file", m.DNSBlacklistFile), zap.Error(err))
			return fmt.Errorf("failed to reload DNS blacklist: %v", err)
		}
		m.mu.Lock()
		m.dnsBlacklist = newDNSBlacklist
		m.mu.Unlock()
	}

	// Rebuild the whitelist (inline entries + file) when a whitelist file is
	// configured. rebuildIPWhitelist swaps the trie under the lock itself, so it
	// must be called without holding m.mu.
	if m.IPWhitelistFile != "" {
		if err := m.rebuildIPWhitelist(); err != nil {
			m.logger.Error("Failed to reload IP whitelist", zap.String("file", m.IPWhitelistFile), zap.Error(err))
			return fmt.Errorf("failed to reload IP whitelist: %v", err)
		}
	}

	// loadRules takes m.mu itself, so it must be called without holding it.
	if err := m.loadRules(m.RuleFiles); err != nil {
		m.logger.Error("Failed to reload rules", zap.Error(err))
		return fmt.Errorf("failed to reload rules: %v", err)
	}

	m.logger.Info("WAF configuration reloaded successfully")
	return nil
}

// loadIPBlacklist parses path and inserts every entry into blacklistTrie.
//
// The trie MUST be taken by pointer. It was previously accepted by value, and
// both callers dereferenced their trie to satisfy that signature, so every
// Insert landed in a copy that was discarded on return. The middleware's own
// trie stayed empty while the loader still logged "IP blacklist loaded" with a
// non-zero entry count -- so the blacklist silently enforced nothing.
func (m *Middleware) loadIPBlacklist(path string, blacklistTrie *iptrie.Trie) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		m.logger.Warn("Skipping IP blacklist load, file does not exist", zap.String("file", path))
		return nil
	}

	blacklist := make(map[string]struct{})
	err := m.blacklistLoader.LoadIPBlacklistFromFile(path, blacklist)
	if err != nil {
		return fmt.Errorf("failed to load IP blacklist: %w", err)
	}

	// Convert the map to CIDRTrie
	for ip := range blacklist {
		var prefix netip.Prefix
		var err error

		if strings.Contains(ip, "/") {
			prefix, err = netip.ParsePrefix(ip)
		} else {
			prefix, err = netip.ParsePrefix(appendCIDR(ip))
		}

		if err != nil {
			m.logger.Warn("Skipping invalid IP in blacklist", zap.String("ip", ip), zap.Error(err))
			continue
		}
		blacklistTrie.Insert(prefix, nil)
	}
	return nil
}

func (m *Middleware) loadDNSBlacklist(path string, blacklistMap map[string]struct{}) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		m.logger.Warn("Skipping DNS blacklist load, file does not exist", zap.String("file", path))
		return nil
	}

	err := m.blacklistLoader.LoadDNSBlacklistFromFile(path, blacklistMap)
	if err != nil {
		return fmt.Errorf("failed to load DNS blacklist: %w", err)
	}
	return nil
}

// ==================== Metrics and Statistics ====================

func (m *Middleware) getRuleHitStats() map[string]int {
	stats := make(map[string]int)
	m.ruleHits.Range(func(key, value interface{}) bool {
		ruleID, ok := key.(RuleID)
		if !ok {
			m.logger.Error("Invalid type for rule ID in ruleHits map", zap.Any("key", key))
			return true // Continue iteration
		}
		// SOTA Pattern: Wait-Free stats collection
		atomicCounter, ok := value.(*atomic.Int64)
		if !ok {
			m.logger.Error("Invalid type for hit count in ruleHits map", zap.Any("value", value))
			return true // Continue iteration
		}
		stats[string(ruleID)] = int(atomicCounter.Load())
		return true
	})
	return stats
}

func (m *Middleware) handleMetricsRequest(w http.ResponseWriter, r *http.Request) error {
	m.logger.Debug("Handling metrics request", zap.String("path", r.URL.Path))
	w.Header().Set("Content-Type", "application/json")

	// Get rate limiter metrics
	var rateLimiterTotalRequests int64
	var rateLimiterBlockedRequests int64
	if m.rateLimiter != nil {
		rateLimiterTotalRequests = m.rateLimiter.GetTotalRequests()
		rateLimiterBlockedRequests = m.rateLimiter.GetBlockedRequests()
	}

	// Collect rule hits using getRuleHitStats
	ruleHits := m.getRuleHitStats()

	// Snapshot the shared counters. The scalar counters are atomic, so each is
	// read with a lock-free Load(). rule_hits_by_phase still needs muMetrics: it
	// is a map, and it used to be handed to json.Marshal by reference so the
	// marshal iterated it while requests wrote to it -- Go's runtime answers that
	// with "concurrent map read and map write", a throw (not a shruggable race)
	// that ServeHTTP's panic recovery turned into a 500. So the map is copied
	// under the lock before it leaves this function.
	totalRequests := m.totalRequests.Load()
	blockedRequests := m.blockedRequests.Load()
	allowedRequests := m.allowedRequests.Load()
	geoIPBlocked := m.geoIPBlocked.Load()
	m.muMetrics.RLock()
	hitsByPhase := make(map[int]int64, len(m.ruleHitsByPhase))
	for phase, hits := range m.ruleHitsByPhase {
		hitsByPhase[phase] = hits
	}
	m.muMetrics.RUnlock()

	// The blacklist counters have their own mutexes.
	m.muIPBlacklistMetrics.Lock()
	ipBlacklistHits := m.IPBlacklistBlockCount
	m.muIPBlacklistMetrics.Unlock()

	m.muDNSBlacklistMetrics.Lock()
	dnsBlacklistHits := m.DNSBlacklistBlockCount
	m.muDNSBlacklistMetrics.Unlock()

	// Collect all metrics
	metrics := map[string]interface{}{
		"total_requests":                totalRequests,
		"blocked_requests":              blockedRequests,
		"allowed_requests":              allowedRequests,
		"rule_hits":                     ruleHits,
		"rule_hits_by_phase":            hitsByPhase,
		"geoip_blocked":                 geoIPBlocked,
		"ip_blacklist_hits":             ipBlacklistHits,
		"dns_blacklist_hits":            dnsBlacklistHits,
		"rate_limiter_requests":         rateLimiterTotalRequests,
		"rate_limiter_blocked_requests": rateLimiterBlockedRequests,
		"rules_loaded":                  m.countLoadedRules(),
		"version":                       wafVersion,
	}
	for k, v := range m.observabilitySnapshot() {
		metrics[k] = v
	}

	jsonMetrics, err := json.Marshal(metrics)
	if err != nil {
		m.logger.Error("Failed to marshal metrics to JSON", zap.Error(err))
		w.WriteHeader(http.StatusInternalServerError)
		return fmt.Errorf("failed to marshal metrics to JSON: %v", err)
	}

	_, err = w.Write(jsonMetrics)
	if err != nil {
		m.logger.Error("Failed to write metrics response", zap.Error(err))
		return fmt.Errorf("failed to write metrics response: %v", err)
	}
	return nil
}

// ==================== Utility Functions ====================

func (m *Middleware) extractValues(target string, r *http.Request, w http.ResponseWriter) (string, []string, error) {
	return m.requestValueExtractor.ExtractValues(target, r, w)
}

// ==================== Unimplemented Functions ====================

func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if m.configLoader == nil {
		m.configLoader = NewConfigLoader(m.logger)
	}
	return m.configLoader.UnmarshalCaddyfile(d, m)
}

// Validate implements caddy.Validator.
func (m *Middleware) Validate() error {
	if m.logLevel == 0 {
		m.logLevel = zapcore.InfoLevel // Default log level
	}

	if err := m.validateClientIPSource(); err != nil {
		return err
	}

	// Validate anomaly threshold
	if m.AnomalyThreshold < 0 {
		return fmt.Errorf("anomaly_threshold cannot be negative: %d", m.AnomalyThreshold)
	}

	// Validate rate limit configuration if enabled
	if m.RateLimit.Requests > 0 {
		if m.RateLimit.Window <= 0 {
			return fmt.Errorf("rate_limit window must be positive when rate limiting is enabled")
		}
		if m.RateLimit.CleanupInterval <= 0 {
			return fmt.Errorf("rate_limit cleanup_interval must be positive when rate limiting is enabled")
		}
	}

	// Validate max request body size
	if m.MaxRequestBodySize < 0 {
		return fmt.Errorf("max_request_body_size cannot be negative: %d", m.MaxRequestBodySize)
	}

	// Validate max response body size
	if m.MaxResponseBodySize < 0 {
		return fmt.Errorf("max_response_body_size cannot be negative: %d", m.MaxResponseBodySize)
	}

	// Validate GeoIP cache size
	if m.GeoIPCacheSize < 0 {
		return fmt.Errorf("geoip_cache_size cannot be negative: %d", m.GeoIPCacheSize)
	}

	// Validate log buffer
	if m.LogBuffer < 0 {
		return fmt.Errorf("log_buffer cannot be negative: %d", m.LogBuffer)
	}

	return nil
}
