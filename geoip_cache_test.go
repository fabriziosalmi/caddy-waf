package caddywaf

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// The GeoIP cache used to keep one entry per distinct client address forever
// (#277): the TTL that should have expired entries was never set, so an
// attacker rotating addresses (cheap with IPv6) grew it without limit. These
// tests pin the bound.

// nthIPv6 returns a distinct IPv6 address for every n.
func nthIPv6(n int) string {
	ip := make(net.IP, net.IPv6len)
	ip[0], ip[1] = 0x20, 0x01
	ip[12], ip[13], ip[14], ip[15] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
	return ip.String()
}

func record(iso string) GeoIPRecord {
	var r GeoIPRecord
	r.Country.ISOCode = iso
	return r
}

func TestGeoIPCacheNeverExceedsTheBound(t *testing.T) {
	const bound = 1000
	gh := NewGeoIPHandler(nil)
	gh.WithGeoIPCache(bound)

	for i := 0; i < 100*bound; i++ {
		ip := nthIPv6(i)
		gh.cacheGeoIPRecord(ip, record("IT"))
		if n := len(gh.geoIPCache); n > bound {
			t.Fatalf("after %d distinct addresses the cache holds %d entries, bound is %d", i+1, n, bound)
		}
		if _, ok := gh.geoIPCache[ip]; !ok {
			t.Fatalf("the address just cached (%s) is missing", ip)
		}
	}
}

// Many goroutines insert distinct addresses while others read and sample the
// size. Run with -race.
func TestGeoIPCacheBoundUnderConcurrency(t *testing.T) {
	const (
		bound   = 512
		writers = 8
		perG    = 20000
	)
	gh := NewGeoIPHandler(nil)
	gh.WithGeoIPCache(bound)

	var wg sync.WaitGroup
	var maxSeen int
	var maxMu sync.Mutex
	stop := make(chan struct{})

	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				gh.cacheGeoIPRecord(nthIPv6(w*perG+i), record("FR"))
			}
		}(w)
	}

	var readers sync.WaitGroup
	for r := 0; r < 4; r++ {
		readers.Add(1)
		go func(r int) {
			defer readers.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				gh.geoIPCacheMutex.RLock()
				_ = gh.geoIPCache[nthIPv6(i%(writers*perG))]
				n := len(gh.geoIPCache)
				gh.geoIPCacheMutex.RUnlock()
				maxMu.Lock()
				if n > maxSeen {
					maxSeen = n
				}
				maxMu.Unlock()
			}
		}(r)
	}

	wg.Wait()
	close(stop)
	readers.Wait()

	gh.geoIPCacheMutex.RLock()
	final := len(gh.geoIPCache)
	gh.geoIPCacheMutex.RUnlock()
	assert.LessOrEqual(t, final, bound)
	assert.LessOrEqual(t, maxSeen, bound, "a reader saw the cache above its bound")
	assert.Positive(t, final)
}

// Caching an address that is already there replaces its record and does not
// empty a full cache.
func TestGeoIPCacheUpdateOfKnownAddressKeepsTheRest(t *testing.T) {
	const bound = 4
	gh := NewGeoIPHandler(nil)
	gh.WithGeoIPCache(bound)
	for i := 0; i < bound; i++ {
		gh.cacheGeoIPRecord(nthIPv6(i), record("DE"))
	}
	gh.cacheGeoIPRecord(nthIPv6(0), record("AT"))

	assert.Len(t, gh.geoIPCache, bound)
	assert.Equal(t, "AT", gh.geoIPCache[nthIPv6(0)].Country.ISOCode)
	assert.Equal(t, "DE", gh.geoIPCache[nthIPv6(bound-1)].Country.ISOCode)
}

// A hit answers from the cache and never touches the database (nil here, so
// a lookup would panic).
func TestGeoIPCacheHitAnswersWithoutTheDatabase(t *testing.T) {
	gh := NewGeoIPHandler(nil)
	gh.WithGeoIPCache(0)
	ip := "203.0.113.7"
	gh.cacheGeoIPRecord(ip, record("IT"))

	in, err := gh.isCountryInListWithCache(ip, net.ParseIP(ip), []string{"it"}, nil)
	require.NoError(t, err)
	assert.True(t, in)
	assert.Equal(t, "IT", gh.getCountryCodeWithCache(ip, net.ParseIP(ip), nil))
}

func TestParseGeoIPCacheSize(t *testing.T) {
	cl := NewConfigLoader(zap.NewNop())

	m := &Middleware{}
	d := caddyfile.NewTestDispenser(`geoip_cache_size 5000`)
	require.True(t, d.Next())
	require.NoError(t, cl.parseGeoIPCacheSize(d, m))
	assert.Equal(t, 5000, m.GeoIPCacheSize)

	for _, bad := range []string{"0", "-1", "lots", ""} {
		d := caddyfile.NewTestDispenser(fmt.Sprintf("geoip_cache_size %s", bad))
		require.True(t, d.Next())
		assert.Error(t, cl.parseGeoIPCacheSize(d, &Middleware{}), "value %q must be refused", bad)
	}

	// Through the whole parser, as a directive of the waf block.
	m = &Middleware{}
	d = caddyfile.NewTestDispenser(`waf {
		rule_file rules.json
		geoip_cache_size 2048
	}`)
	require.NoError(t, cl.UnmarshalCaddyfile(d, m))
	assert.Equal(t, 2048, m.GeoIPCacheSize)
}

func TestValidateRefusesNegativeGeoIPCacheSize(t *testing.T) {
	m := &Middleware{GeoIPCacheSize: -1}
	err := m.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "geoip_cache_size")
}

// Provision hands geoip_cache_size to the GeoIP handler, and an unset value
// gets the default bound.
func TestProvisionBoundsTheGeoIPCache(t *testing.T) {
	for _, tc := range []struct {
		size, want int
	}{{0, DefaultGeoIPCacheSize}, {300, 300}} {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			dir := t.TempDir()
			rules := filepath.Join(dir, "rules.json")
			require.NoError(t, os.WriteFile(rules, []byte(`[{"id": "r1", "phase": 1, "pattern": "x", "targets": ["URI"], "severity": "LOW", "action": "log", "score": 1}]`), 0o600))
			m := &Middleware{
				RuleFiles:      []string{rules},
				LogFilePath:    filepath.Join(dir, "waf.log"),
				GeoIPCacheSize: tc.size,
			}
			ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
			defer cancel()
			require.NoError(t, m.Provision(ctx))
			defer func() { _ = m.Shutdown(context.Background()) }()

			require.NotNil(t, m.geoIPHandler)
			assert.Equal(t, tc.want, m.geoIPHandler.geoIPCacheMax)
			assert.NotNil(t, m.geoIPHandler.geoIPCache)
		})
	}
}
