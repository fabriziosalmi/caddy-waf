package caddywaf

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// provisionWithLists is a module with rules, an IP blacklist, an IP whitelist
// and a DNS blacklist loaded.
func provisionWithLists(t *testing.T) *Middleware {
	t.Helper()
	return provisionWAF(t, blockRule("URI"), func(m *Middleware, dir string) {
		write := func(name, body string) string {
			p := filepath.Join(dir, name)
			require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
			return p
		}
		m.IPBlacklistFile = write("ip_blacklist.txt", "192.0.2.1\n")
		m.IPWhitelistFile = write("ip_whitelist.txt", "198.51.100.1\n")
		m.DNSBlacklistFile = write("dns_blacklist.txt", "blocked.example\n")
	})
}

// TestUnloadReleasesTheLoadedData: Shutdown stopped the background work but
// kept the rules and the lists. Something can keep an unloaded instance
// reachable (with reverse_proxy stream_close_delay, a WebSocket opened through
// the old config holds the old route until it closes), and each such instance
// then kept a full copy of the lists in memory (#286).
func TestUnloadReleasesTheLoadedData(t *testing.T) {
	m := provisionWithLists(t)
	require.NotEmpty(t, m.Rules)
	require.NotNil(t, m.ipBlacklist)
	require.NotNil(t, m.ipWhitelist)
	require.NotEmpty(t, m.dnsBlacklist)

	require.NoError(t, m.Shutdown(context.Background()))

	assert.Nil(t, m.Rules)
	assert.Nil(t, m.ipBlacklist)
	assert.Nil(t, m.ipWhitelist)
	assert.Nil(t, m.dnsBlacklist)
	assert.Zero(t, m.countLoadedRules())
}

// TestRequestReachingAnUnloadedModuleIsRefused: once the rules are released, a
// request that still reaches the instance must not pass unchecked. It is
// refused with 503, attack or not, and never reaches the upstream.
func TestRequestReachingAnUnloadedModuleIsRefused(t *testing.T) {
	m := provisionWithLists(t)
	require.NoError(t, m.Shutdown(context.Background()))

	for _, target := range []string{"/benign", "/?q=$(id)"} {
		reached, code := serve(t, m, httptest.NewRequest(http.MethodGet, target, nil))
		assert.False(t, reached, "%s: the upstream must not run after unload", target)
		assert.Equal(t, http.StatusServiceUnavailable, code, target)
	}
}

// TestUnloadDuringRequestsNeverPassesAnAttack: requests keep arriving while
// the module is unloaded. Each one is either inspected with the rules or
// refused; none reaches the upstream with the rules gone. Run with -race, it
// also checks that the release is ordered against the phase evaluations.
func TestUnloadDuringRequestsNeverPassesAnAttack(t *testing.T) {
	m := provisionWithLists(t)

	var reached, blocked, refused atomic.Int64
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached.Add(1)
		return nil
	})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rec := httptest.NewRecorder()
				_ = m.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?q=$(id)", nil), next)
				switch rec.Code {
				case http.StatusForbidden:
					blocked.Add(1)
				case http.StatusServiceUnavailable:
					refused.Add(1)
				}
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	require.NoError(t, m.Shutdown(context.Background()))
	time.Sleep(50 * time.Millisecond)
	close(stop)
	wg.Wait()

	assert.Zero(t, reached.Load(), "an attack reached the upstream during the unload")
	assert.Positive(t, blocked.Load(), "requests before the unload are blocked by the rules")
	assert.Positive(t, refused.Load(), "requests after the unload are refused")
}
