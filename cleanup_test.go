package caddywaf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap/zapcore"
)

// moduleGoroutines counts the running goroutines of each background task of
// the module, by the function that started them ("created by" in the stack
// dump), so a goroutine is counted once whatever it is doing.
func moduleGoroutines() map[string]int {
	creators := map[string]string{
		"watcher":      "github.com/fabriziosalmi/caddy-waf.(*Middleware).startFileWatcher",
		"fsnotify":     "github.com/fsnotify/fsnotify.",
		"log worker":   "github.com/fabriziosalmi/caddy-waf.(*Middleware).StartLogWorker",
		"tor":          "github.com/fabriziosalmi/caddy-waf.(*TorConfig).Provision",
		"rate limiter": "github.com/fabriziosalmi/caddy-waf.(*RateLimiter).startCleanup",
	}
	buf := make([]byte, 1<<22)
	buf = buf[:runtime.Stack(buf, true)]
	counts := map[string]int{}
	for _, line := range strings.Split(string(buf), "\n") {
		creator, ok := strings.CutPrefix(line, "created by ")
		if !ok {
			continue
		}
		for name, prefix := range creators {
			if strings.HasPrefix(creator, prefix) {
				counts[name]++
			}
		}
	}
	return counts
}

// wafConfig is the JSON of a module with every background task enabled: two
// watched files, the log file, the rate limiter and Tor updates.
func wafConfig(t *testing.T, dir, torURL string, rateLimit map[string]any) json.RawMessage {
	t.Helper()
	rules := filepath.Join(dir, "rules.json")
	require.NoError(t, os.WriteFile(rules, []byte(blockRule("URI")), 0o600))
	blacklist := filepath.Join(dir, "ip_blacklist.txt")
	require.NoError(t, os.WriteFile(blacklist, []byte("192.0.2.1\n"), 0o600))
	raw, err := json.Marshal(map[string]any{
		"rule_files":        []string{rules},
		"ip_blacklist_file": blacklist,
		"LogFilePath":       filepath.Join(dir, "waf.log"),
		"anomaly_threshold": 10,
		"RateLimit":         rateLimit,
		"tor": map[string]any{
			"enabled":                  true,
			"custom_tor_exit_node_url": torURL,
			"tor_ip_blacklist_file":    filepath.Join(dir, "tor.txt"),
			"update_interval":          "20ms",
		},
	})
	require.NoError(t, err)
	return raw
}

// torServer serves one exit node and counts the downloads.
func torServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Connection", "close")
		fmt.Fprintln(w, "192.0.2.77")
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// TestCaddyReleasesTheModuleOnUnload: the module had no Cleanup, the method
// Caddy calls when it unloads a module, so Shutdown never ran inside Caddy.
// Every config reload left the old instance's log file open and its file
// watchers, log worker, rate limiter cleanup and Tor updates running. The
// module is loaded and unloaded here through Caddy's own context.
func TestCaddyReleasesTheModuleOnUnload(t *testing.T) {
	tor, hits := torServer(t)
	dir := t.TempDir()
	cfg := wafConfig(t, dir, tor.URL, map[string]any{
		"requests": 10, "window": int64(time.Minute), "cleanup_interval": int64(time.Minute),
	})

	before := moduleGoroutines()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	mod, err := ctx.LoadModuleByID("http.handlers.waf", cfg)
	require.NoError(t, err)
	m := mod.(*Middleware)
	logFile := m.logFile
	require.NotNil(t, logFile, "the log file is open")

	want := map[string]int{"watcher": 2, "fsnotify": 2, "log worker": 1, "tor": 1, "rate limiter": 1}
	var loaded map[string]int
	require.Eventually(t, func() bool {
		loaded = moduleGoroutines()
		for name, n := range want {
			if loaded[name] != before[name]+n {
				return false
			}
		}
		return true
	}, 3*time.Second, 10*time.Millisecond, "the goroutines of the loaded module: want %v more than %v", want, before)
	require.Eventually(t, func() bool { return hits.Load() >= 2 }, 3*time.Second, 10*time.Millisecond,
		"the Tor list is downloaded again on schedule")

	cancel() // what Caddy does to the old config on a reload

	_, err = logFile.Write([]byte("x"))
	assert.ErrorIs(t, err, os.ErrClosed, "the log file is closed")
	assert.Eventually(t, func() bool {
		after := moduleGoroutines()
		for name := range loaded {
			if after[name] != before[name] {
				return false
			}
		}
		return true
	}, 3*time.Second, 20*time.Millisecond, "every goroutine of the module has exited")
	stopped := hits.Load()
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, stopped, hits.Load(), "no Tor download after the unload")
}

// TestCaddyReleasesAModuleWhoseProvisionFailed: Caddy calls Cleanup on a module
// whose Provision returned an error. Here the rate limit is invalid, which
// Provision rejects after it has started the log worker, the Tor updates and
// the file watchers; they must stop, and Cleanup must not panic on what
// Provision never set up.
func TestCaddyReleasesAModuleWhoseProvisionFailed(t *testing.T) {
	tor, _ := torServer(t)
	dir := t.TempDir()
	cfg := wafConfig(t, dir, tor.URL, map[string]any{"requests": 10})

	before := moduleGoroutines()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	_, err := ctx.LoadModuleByID("http.handlers.waf", cfg)
	require.ErrorContains(t, err, "invalid rate limit configuration")
	after := moduleGoroutines()
	for _, name := range []string{"watcher", "fsnotify", "log worker", "tor"} {
		assert.Equal(t, before[name], after[name], "%s goroutines after the failed Provision", name)
	}
}

// TestLoggingAfterShutdownDoesNotPanic: a handler still running when Caddy
// unloads the module (an upgraded connection, or one past the grace period)
// still logs. StopLogWorker used to close the channel, and a send on a closed
// channel panics even in a select with a default case. Shutdown also runs
// twice without panicking.
func TestLoggingAfterShutdownDoesNotPanic(t *testing.T) {
	m := provisionWAF(t, blockRule("URI"), nil)
	require.NoError(t, m.Shutdown(context.Background()))
	req := httptest.NewRequest(http.MethodGet, "/late", nil)
	assert.NotPanics(t, func() { m.logRequest(zapcore.ErrorLevel, "late request", req) })
	assert.NotPanics(t, func() { _ = m.Shutdown(context.Background()) })
}
