package caddywaf

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/phemmer/go-iptrie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// listServer serves an IP blacklist over HTTPS. The handler can be replaced
// while it runs, and hits counts the requests.
type listServer struct {
	*httptest.Server
	handler atomic.Pointer[http.HandlerFunc]
	hits    atomic.Int32
}

func newListServer(t *testing.T, list string) *listServer {
	t.Helper()
	s := &listServer{}
	s.serve(list)
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		(*s.handler.Load())(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) handle(h http.HandlerFunc) { s.handler.Store(&h) }

func (s *listServer) serve(list string) {
	s.handle(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, list) })
}

// startList starts the updates of cfg from the server, with the copy of the
// list in a directory of the test, and returns the middleware that enforces it
// and the lines it logs.
func startList(t *testing.T, s *listServer, cfg *IPBlacklistURLConfig) (*Middleware, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	m := &Middleware{logger: zap.New(core), ipBlacklist: iptrie.NewTrie(), IPBlacklistURL: cfg}
	cfg.transport = s.Client().Transport
	require.NoError(t, cfg.start(m.logger, func(list *iptrie.Trie) {
		m.mu.Lock()
		m.urlIPBlacklist = list
		m.mu.Unlock()
	}))
	t.Cleanup(cfg.stop)
	return m, logs
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	require.Eventually(t, condition, 5*time.Second, 5*time.Millisecond, what)
}

func failures(logs *observer.ObservedLogs) []observer.LoggedEntry {
	return logs.FilterMessageSnippet("Failed to update the IP blacklist").All()
}

func TestIPBlacklistURLCaddyfile(t *testing.T) {
	parse := func(directives string) (*Middleware, error) {
		m := &Middleware{}
		d := caddyfile.NewTestDispenser("waf {\n rule_file rules.json\n " + directives + "\n}")
		return m, NewConfigLoader(zap.NewNop()).UnmarshalCaddyfile(d, m)
	}

	m, err := parse("ip_blacklist_url https://example.com/list.txt")
	require.NoError(t, err)
	assert.Equal(t, &IPBlacklistURLConfig{URL: "https://example.com/list.txt"}, m.IPBlacklistURL)

	m, err = parse("ip_blacklist_url https://example.com/list.txt {\n update_interval 1h\n timeout 5s\n max_size 2048\n }")
	require.NoError(t, err)
	assert.Equal(t, &IPBlacklistURLConfig{
		URL:            "https://example.com/list.txt",
		UpdateInterval: caddy.Duration(time.Hour),
		Timeout:        caddy.Duration(5 * time.Second),
		MaxSize:        2048,
	}, m.IPBlacklistURL)

	for name, directives := range map[string]string{
		"no URL":           "ip_blacklist_url",
		"two URLs":         "ip_blacklist_url https://example.com/a https://example.com/b",
		"set twice":        "ip_blacklist_url https://example.com/a\n ip_blacklist_url https://example.com/b",
		"zero interval":    "ip_blacklist_url https://example.com/a {\n update_interval 0s\n }",
		"negative timeout": "ip_blacklist_url https://example.com/a {\n timeout -1s\n }",
		"not a size":       "ip_blacklist_url https://example.com/a {\n max_size big\n }",
		"unknown option":   "ip_blacklist_url https://example.com/a {\n provider x\n }",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(directives)
			assert.Error(t, err)
		})
	}
}

// The list blocks next to ip_blacklist_file, and an update replaces it whole.
func TestIPBlacklistURLUpdatesOnItsInterval(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	s := newListServer(t, "192.0.2.1\n198.51.100.0/24\n2001:db8::/32\n")
	m, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL, UpdateInterval: caddy.Duration(20 * time.Millisecond)})
	file := filepath.Join(t.TempDir(), "ip_blacklist.txt")
	require.NoError(t, os.WriteFile(file, []byte("203.0.113.9\n"), 0o600))
	m.blacklistLoader = NewBlacklistLoader(m.logger)
	require.NoError(t, m.loadIPBlacklist(file, m.ipBlacklist))

	eventually(t, "the first list is in use", func() bool { return m.isIPBlacklisted("192.0.2.1:4000") })
	assert.True(t, m.isIPBlacklisted("198.51.100.77"))
	assert.True(t, m.isIPBlacklisted("[2001:db8::5]:4000"))
	assert.True(t, m.isIPBlacklisted("203.0.113.9"), "the file still blocks")
	assert.False(t, m.isIPBlacklisted("192.0.2.2"))

	s.serve("192.0.2.2\n")
	eventually(t, "the second list is in use", func() bool { return m.isIPBlacklisted("192.0.2.2") })
	assert.False(t, m.isIPBlacklisted("192.0.2.1"), "an address that left the list is not blocked any more")
	assert.True(t, m.isIPBlacklisted("203.0.113.9"))
	assert.Empty(t, failures(logs))
}

func TestIPBlacklistURLIsHTTPSOnly(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for _, u := range []string{"http://example.com/list.txt", "ftp://example.com/list.txt", "/etc/list.txt", "https://", ""} {
		cfg := &IPBlacklistURLConfig{URL: u}
		assert.Error(t, cfg.start(zap.NewNop(), nil), u)
		cfg.stop()
	}

	// A redirect cannot leave HTTPS either.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "192.0.2.1") }))
	defer plain.Close()
	s := newListServer(t, "")
	s.handle(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, plain.URL, http.StatusFound) })
	m, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL})
	eventually(t, "the redirect is refused", func() bool { return len(failures(logs)) == 1 })
	assert.False(t, m.isIPBlacklisted("192.0.2.1"))
}

func TestIPBlacklistURLLimits(t *testing.T) {
	assert.Error(t, (&IPBlacklistURLConfig{URL: "https://example.com", MaxSize: -1}).start(zap.NewNop(), nil))
	assert.Error(t, (&IPBlacklistURLConfig{URL: "https://example.com", Timeout: -1}).start(zap.NewNop(), nil))

	t.Run("defaults", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		s := newListServer(t, "192.0.2.1\n")
		cfg := &IPBlacklistURLConfig{URL: s.URL}
		startList(t, s, cfg)
		assert.Equal(t, caddy.Duration(24*time.Hour), cfg.UpdateInterval)
		assert.Equal(t, caddy.Duration(30*time.Second), cfg.Timeout)
		assert.EqualValues(t, 10<<20, cfg.MaxSize)
	})

	t.Run("max_size", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		list := "192.0.2.1\n192.0.2.2\n"
		s := newListServer(t, list)
		fits := &IPBlacklistURLConfig{URL: s.URL, MaxSize: int64(len(list)), transport: s.Client().Transport, Timeout: caddy.Duration(time.Minute)}
		_, err := fits.download(context.Background())
		assert.NoError(t, err)

		m, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL, MaxSize: int64(len(list)) - 1})
		eventually(t, "the list is refused", func() bool { return len(failures(logs)) == 1 })
		assert.Contains(t, failures(logs)[0].ContextMap()["error"], "max_size")
		assert.False(t, m.isIPBlacklisted("192.0.2.1"), "no part of a list over the limit is used")
	})

	t.Run("timeout", func(t *testing.T) {
		t.Setenv("XDG_DATA_HOME", t.TempDir())
		s := newListServer(t, "")
		s.handle(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintln(w, "192.0.2.1")
			w.(http.Flusher).Flush()
			<-r.Context().Done() // the rest never comes
		})
		m, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL, Timeout: caddy.Duration(50 * time.Millisecond)})
		eventually(t, "the download is given up", func() bool { return len(failures(logs)) == 1 })
		assert.False(t, m.isIPBlacklisted("192.0.2.1"))
	})
}

func TestIPBlacklistURLFormat(t *testing.T) {
	trie, entries, err := parseIPBlacklist("# comment\r\n\r\n 192.0.2.1 \r\n198.51.100.7/24\n2001:db8::1\n2001:db8:1::/48")
	require.NoError(t, err)
	assert.Equal(t, 4, entries)
	m := &Middleware{logger: zap.NewNop(), urlIPBlacklist: trie}
	for addr, listed := range map[string]bool{
		"192.0.2.1": true, "198.51.100.200": true, "2001:db8::1": true, "2001:db8:1::9": true,
		"192.0.2.2": false, "2001:db8::2": false,
	} {
		assert.Equal(t, listed, m.isIPBlacklisted(addr), addr)
	}

	for name, list := range map[string]string{
		"empty":         "",
		"comments only": "# nothing today\n",
		"HTML":          "<!DOCTYPE html>\n<html></html>\n",
		"CSV":           "192.0.2.1,vpn\n",
		"ZIP":           "PK\x03\x04\x14\x00",
		"one bad line":  "192.0.2.1\n192.0.2.256\n",
	} {
		_, _, err := parseIPBlacklist(list)
		assert.ErrorContains(t, err, "invalid list", name)
	}
}

// A failed or invalid download leaves the last good list in use, says so in the
// log, and the list is still there after a restart while the URL is down.
func TestIPBlacklistURLKeepsTheLastGoodList(t *testing.T) {
	for name, broken := range map[string]http.HandlerFunc{
		"error status": func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "192.0.2.9", http.StatusBadGateway) },
		"invalid file": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "192.0.2.9\n<html>") },
		"cut short": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			fmt.Fprintln(w, "192.0.2.9")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("XDG_DATA_HOME", t.TempDir())
			s := newListServer(t, "192.0.2.1\n")
			cfg := &IPBlacklistURLConfig{URL: s.URL + "/list?token=secret", UpdateInterval: caddy.Duration(20 * time.Millisecond)}
			m, logs := startList(t, s, cfg)
			eventually(t, "the good list is in use and saved", func() bool {
				_, err := os.Stat(cfg.copyPath())
				return err == nil && m.isIPBlacklisted("192.0.2.1")
			})

			s.handle(broken)
			eventually(t, "the failure is logged", func() bool { return len(failures(logs)) > 0 })
			assert.Equal(t, zapcore.ErrorLevel, failures(logs)[0].Level)
			assert.True(t, m.isIPBlacklisted("192.0.2.1"))
			assert.False(t, m.isIPBlacklisted("192.0.2.9"))
			cfg.stop()

			restarted, logs2 := startList(t, s, &IPBlacklistURLConfig{URL: cfg.URL})
			assert.True(t, restarted.isIPBlacklisted("192.0.2.1"), "in use before the first download")
			eventually(t, "the failure is logged", func() bool { return len(failures(logs2)) == 1 })
			assert.True(t, restarted.isIPBlacklisted("192.0.2.1"))

			for _, entry := range append(logs.All(), logs2.All()...) {
				assert.NotContains(t, fmt.Sprint(entry.Message, entry.ContextMap()), "secret", "a token in the URL is not logged")
			}
		})
	}
}

// The error of a request that got no answer repeats the URL.
func TestIPBlacklistURLHidesATokenWhenTheHostIsDown(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	s := newListServer(t, "")
	s.Close()
	_, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL + "/list?token=secret"})
	eventually(t, "the failure is logged", func() bool { return len(failures(logs)) == 1 })
	assert.NotContains(t, fmt.Sprint(failures(logs)[0].ContextMap()), "secret")
}

// The WAF works without a writable data directory, only without the copy.
func TestIPBlacklistURLWithoutAWritableDirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	t.Setenv("XDG_DATA_HOME", file)
	s := newListServer(t, "192.0.2.1\n")
	m, logs := startList(t, s, &IPBlacklistURLConfig{URL: s.URL})
	eventually(t, "the missing copy is logged", func() bool {
		return logs.FilterMessageSnippet("Could not save a copy").Len() == 1
	})
	assert.True(t, m.isIPBlacklisted("192.0.2.1"))
}

// Loaded and unloaded through Caddy's own context: the update loop ends with the
// module, and a download still running is aborted instead of holding up a reload.
func TestCaddyStopsIPBlacklistURLUpdatesOnUnload(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	s := newListServer(t, "192.0.2.1\n")
	previous := http.DefaultTransport
	http.DefaultTransport = s.Client().Transport
	defer func() { http.DefaultTransport = previous }()

	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	require.NoError(t, os.WriteFile(rules, []byte(blockRule("URI")), 0o600))
	load := func() (*Middleware, context.CancelFunc) {
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		mod, err := ctx.LoadModuleByID("http.handlers.waf", fmt.Appendf(nil,
			`{"rule_files": [%q], "LogFilePath": %q, "ip_blacklist_url": {"url": %q, "update_interval": "20ms"}}`,
			rules, filepath.Join(dir, "waf.log"), s.URL))
		require.NoError(t, err)
		return mod.(*Middleware), cancel
	}
	goroutines := func() int {
		buf := make([]byte, 1<<22)
		return bytes.Count(buf[:runtime.Stack(buf, true)], []byte("caddy-waf.(*IPBlacklistURLConfig).start in goroutine"))
	}

	m, unload := load()
	eventually(t, "it updates more than once", func() bool { return s.hits.Load() >= 2 })
	for client, status := range map[string]int{"192.0.2.1:4000": http.StatusForbidden, "192.0.2.2:4000": http.StatusOK} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = client
		w := httptest.NewRecorder()
		require.NoError(t, m.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })))
		assert.Equal(t, status, w.Code, client)
	}
	assert.Equal(t, 1, goroutines())
	unload()
	assert.Equal(t, 0, goroutines(), "the update loop ended with the module")
	hits := s.hits.Load()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, hits, s.hits.Load(), "no download after the unload")

	started := make(chan struct{}, 1)
	s.handle(func(_ http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-r.Context().Done()
	})
	_, unload = load()
	<-started
	begin := time.Now()
	unload()
	assert.Less(t, time.Since(begin), 5*time.Second, "the running download was aborted")
	assert.Equal(t, 0, goroutines())
}
