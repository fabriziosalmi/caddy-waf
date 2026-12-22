package caddywaf

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/oschwald/maxminddb-golang"
	"go.uber.org/zap"
)

// DefaultGeoIPCacheSize is the number of client addresses whose GeoIP record
// the cache keeps when geoip_cache_size is not set.
const DefaultGeoIPCacheSize = 65536

// GeoIPHandler struct
type GeoIPHandler struct {
	logger *zap.Logger
	// geoIPCache maps a client address to its country record. It never holds
	// more than geoIPCacheMax entries (#277): one entry per distinct client
	// address used to stay forever, so memory grew with every new address
	// (cheap to rotate with IPv6).
	geoIPCache                  map[string]GeoIPRecord
	geoIPCacheMax               int
	geoIPCacheMutex             sync.RWMutex
	geoIPLookupFallbackBehavior string // "default", "none", or a specific country code
}

// NewGeoIPHandler creates a new GeoIPHandler with a given logger
func NewGeoIPHandler(logger *zap.Logger) *GeoIPHandler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &GeoIPHandler{logger: logger}
}

// WithGeoIPCache enables GeoIP lookup caching for at most maxEntries client
// addresses. Zero or less means DefaultGeoIPCacheSize.
func (gh *GeoIPHandler) WithGeoIPCache(maxEntries int) {
	if maxEntries <= 0 {
		maxEntries = DefaultGeoIPCacheSize
	}
	gh.geoIPCache = make(map[string]GeoIPRecord)
	gh.geoIPCacheMax = maxEntries
}

// WithGeoIPLookupFallbackBehavior configures the fallback behavior for GeoIP lookups.
func (gh *GeoIPHandler) WithGeoIPLookupFallbackBehavior(behavior string) {
	gh.geoIPLookupFallbackBehavior = behavior
}

// LoadGeoIPDatabase opens the geoip database
func (gh *GeoIPHandler) LoadGeoIPDatabase(path string) (*maxminddb.Reader, error) {
	if path == "" {
		gh.logger.Error("No GeoIP database path specified")
		return nil, fmt.Errorf("no GeoIP database path specified")
	}

	gh.logger.Debug("Loading GeoIP database", zap.String("path", path))

	reader, err := maxminddb.Open(path)
	if err != nil {
		gh.logger.Error("Failed to load GeoIP database", zap.String("path", path), zap.Error(err))
		return nil, fmt.Errorf("failed to load GeoIP database: %w", err)
	}
	gh.logger.Info("GeoIP database loaded", zap.String("path", path))
	return reader, nil
}

// IsCountryInList checks if an IP belongs to a list of countries
func (gh *GeoIPHandler) IsCountryInList(remoteAddr string, countryList []string, geoIP *maxminddb.Reader) (bool, error) {
	if geoIP == nil {
		return false, fmt.Errorf("geoip database not loaded")
	}

	// Extract IP address without port
	ip := extractIP(remoteAddr)

	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		gh.logger.Debug("Invalid IP address", zap.String("ip", ip))
		return false, fmt.Errorf("invalid IP address: %s", ip)
	}

	return gh.isCountryInListWithCache(ip, parsedIP, countryList, geoIP)
}

// getCountryCode extracts the country code for logging purposes
func (gh *GeoIPHandler) GetCountryCode(remoteAddr string, geoIP *maxminddb.Reader) string {
	if geoIP == nil {
		gh.logger.Error("GeoIP database not loaded for GetCountryCode")
		return "N/A"
	}

	ip, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		// fallback to input IP
		ip = remoteAddr
	}

	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		gh.logger.Debug("Invalid IP address for GetCountryCode", zap.String("ip", ip))
		return "N/A"
	}

	return gh.getCountryCodeWithCache(ip, parsedIP, geoIP)
}

func (gh *GeoIPHandler) isCountryInListWithCache(ip string, parsedIP net.IP, countryList []string, geoIP *maxminddb.Reader) (bool, error) {
	// Check cache first
	if gh.geoIPCache != nil {
		gh.geoIPCacheMutex.RLock()
		if record, ok := gh.geoIPCache[ip]; ok {
			gh.geoIPCacheMutex.RUnlock()
			return gh.isCountryInRecord(record, countryList), nil
		}
		gh.geoIPCacheMutex.RUnlock()
	}

	var record GeoIPRecord
	err := geoIP.Lookup(parsedIP, &record)
	if err != nil {
		gh.logger.Error("GeoIP lookup failed", zap.String("ip", ip), zap.Error(err))
		return gh.handleGeoIPLookupError(err, countryList) // Helper function for error handling
	}

	// Cache the record
	if gh.geoIPCache != nil {
		gh.cacheGeoIPRecord(ip, record) // Helper function for caching
	}
	return gh.isCountryInRecord(record, countryList), nil // Helper function for country check
}

func (gh *GeoIPHandler) getCountryCodeWithCache(ip string, parsedIP net.IP, geoIP *maxminddb.Reader) string {
	// Check cache first for GetCountryCode as well for consistency and potential perf gain
	if gh.geoIPCache != nil {
		gh.geoIPCacheMutex.RLock()
		if record, ok := gh.geoIPCache[ip]; ok {
			gh.geoIPCacheMutex.RUnlock()
			return record.Country.ISOCode
		}
		gh.geoIPCacheMutex.RUnlock()
	}

	var record GeoIPRecord
	err := geoIP.Lookup(parsedIP, &record)
	if err != nil {
		gh.logger.Debug("GeoIP lookup failed for getCountryCode", zap.String("ip", ip), zap.Error(err))
		return "N/A"
	}

	// Cache the record for GetCountryCode as well
	if gh.geoIPCache != nil {
		gh.cacheGeoIPRecord(ip, record)
	}

	return record.Country.ISOCode
}

// Helper function to check if the country in the record is in the country list
func (gh *GeoIPHandler) isCountryInRecord(record GeoIPRecord, countryList []string) bool {
	for _, country := range countryList {
		if strings.EqualFold(record.Country.ISOCode, country) {
			return true
		}
	}
	return false
}

// Helper function to handle GeoIP lookup errors based on fallback behavior
func (gh *GeoIPHandler) handleGeoIPLookupError(err error, countryList []string) (bool, error) {
	switch gh.geoIPLookupFallbackBehavior {
	case "default":
		// Log at debug level as it's a fallback scenario, not necessarily an error for the overall operation
		gh.logger.Debug("GeoIP lookup failed, using default fallback (not in list)", zap.Error(err))
		return false, nil // Treat as not in the list
	case "none":
		gh.logger.Debug("GeoIP lookup failed, using none fallback", zap.Error(err))
		return false, fmt.Errorf("geoip lookup failed: %w", err) // Propagate the error
	case "": // No fallback configured, maintain existing behavior
		gh.logger.Debug("GeoIP lookup failed, no fallback defined", zap.Error(err))
		return false, fmt.Errorf("geoip lookup failed: %w", err) // Propagate the error
	default: // Configurable fallback country code
		gh.logger.Debug("GeoIP lookup failed, using configured fallback", zap.String("fallbackCountry", gh.geoIPLookupFallbackBehavior), zap.Error(err))
		for _, country := range countryList {
			if strings.EqualFold(gh.geoIPLookupFallbackBehavior, country) {
				return true, nil // Treat as in the list for the fallback country
			}
		}
		return false, nil // Treat as not in the list if fallback country is not in the list
	}
}

// cacheGeoIPRecord stores the record for ip. When the cache is full and ip is
// a new address, the cache is emptied first, so it never holds more than
// geoIPCacheMax entries.
//
// Emptying the whole cache, rather than evicting one entry, is deliberate: it
// needs nothing beyond the map and the lock already held, and the bound is
// exact. A miss costs the MMDB lookup the cache only shortcuts, so right after
// a reset lookups are as fast as with no cache, and a set of active addresses
// smaller than the bound never triggers one. An LRU would keep the addresses
// seen recently across a reset, but it needs a list node per entry and a write
// lock on every hit to reorder it, where a hit here takes only the read lock.
func (gh *GeoIPHandler) cacheGeoIPRecord(ip string, record GeoIPRecord) {
	gh.geoIPCacheMutex.Lock()
	defer gh.geoIPCacheMutex.Unlock()
	if _, ok := gh.geoIPCache[ip]; !ok && len(gh.geoIPCache) >= gh.geoIPCacheMax {
		clear(gh.geoIPCache)
	}
	gh.geoIPCache[ip] = record
}

// IsASNInList checks if an IP belongs to a list of blocked ASNs
func (gh *GeoIPHandler) IsASNInList(remoteAddr string, blockedASNs []string, geoIP *maxminddb.Reader) (bool, error) {
	if geoIP == nil {
		return false, fmt.Errorf("geoip database not loaded")
	}

	// Extract IP address without port
	ip := extractIP(remoteAddr)
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		gh.logger.Debug("Invalid IP address for ASN lookup", zap.String("ip", ip))
		return false, fmt.Errorf("invalid IP address: %s", ip)
	}

	var record ASNRecord
	err := geoIP.Lookup(parsedIP, &record)
	if err != nil {
		gh.logger.Error("GeoIP ASN lookup failed", zap.String("ip", ip), zap.Error(err))
		return false, fmt.Errorf("geoip lookup failed: %w", err)
	}

	asnStr := strconv.FormatUint(uint64(record.AutonomousSystemNumber), 10)
	for _, blockedASN := range blockedASNs {
		if asnStr == blockedASN {
			return true, nil
		}
	}
	return false, nil
}

// GetASN extracts the ASN for logging purposes
func (gh *GeoIPHandler) GetASN(remoteAddr string, geoIP *maxminddb.Reader) string {
	if geoIP == nil {
		return "N/A"
	}
	ipConf, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		ipConf = remoteAddr
	}

	parsedIP := net.ParseIP(ipConf)
	if parsedIP == nil {
		return "N/A"
	}

	var record ASNRecord
	err = geoIP.Lookup(parsedIP, &record)
	if err != nil {
		return "N/A"
	}
	return fmt.Sprintf("AS%d %s", record.AutonomousSystemNumber, record.AutonomousSystemOrganization)
}
