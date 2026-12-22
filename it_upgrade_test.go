//go:build it

package caddywaf_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddytest"
	_ "github.com/fabriziosalmi/caddy-waf"
)

// A real Caddy with `waf` in front of `reverse_proxy`: a WebSocket-style
// upgrade (#281) and an SSE stream (#282) pass through the WAF, and a Phase 3
// rule still refuses an upgrade whose response headers it matches.

const upgradeRulesPhase3 = `[
  {"id": "it-resp-header", "phase": 3, "pattern": "evil", "targets": ["RESPONSE_HEADERS:X-Evil"],
   "severity": "HIGH", "action": "block", "score": 10, "description": "Response header test rule."}
]`

const upgradeRulesPhase3And4 = `[
  {"id": "it-resp-header", "phase": 3, "pattern": "evil", "targets": ["RESPONSE_HEADERS:X-Evil"],
   "severity": "HIGH", "action": "block", "score": 10, "description": "Response header test rule."},
  {"id": "it-resp-body", "phase": 4, "pattern": "never-in-any-body-xyz", "targets": ["RESPONSE_BODY"],
   "severity": "HIGH", "action": "block", "score": 10, "description": "Puts the recorder in inspect mode."}
]`

// upgradeBackend is the upstream: /ws and /ws-evil switch protocols and echo
// lines, /events streams two server-sent events and holds the second until
// the client confirmed the first one arrived.
func upgradeBackend(t *testing.T, gotFirst <-chan struct{}) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws", "/ws-evil":
			if r.URL.Path == "/ws-evil" {
				w.Header().Set("X-Evil", "evil")
			}
			w.Header().Set("Upgrade", "websocket")
			w.Header().Set("Connection", "Upgrade")
			w.WriteHeader(http.StatusSwitchingProtocols)
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			for {
				line, err := brw.ReadString('\n')
				if err != nil {
					return
				}
				_, _ = brw.WriteString("echo: " + line)
				if brw.Flush() != nil {
					return
				}
			}
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: first\n\n")
			_ = http.NewResponseController(w).Flush()
			select {
			case <-gotFirst:
				_, _ = io.WriteString(w, "data: second\n\n")
			case <-time.After(3 * time.Second):
				// The client never saw the first event while the stream was
				// open: the flush did not reach the wire.
				_, _ = io.WriteString(w, "data: flush-was-dropped\n\n")
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func initUpgradeCaddy(t *testing.T, backend, rules string) {
	t.Helper()
	ruleFile := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(ruleFile, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	tester := caddytest.NewTester(t)
	tester.InitServer(fmt.Sprintf(`
	{
		skip_install_trust
		admin localhost:2999
		http_port     9080
		https_port    9443
		grace_period  1ns
	}
	http://localhost:9080 {
		route {
			waf {
				anomaly_threshold 5
				rule_file %s
				log_severity error
			}
			reverse_proxy %s
		}
	}
	`, ruleFile, strings.TrimPrefix(backend, "http://")), "caddyfile")
}

func dialCaddyUpgrade(t *testing.T, path string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", "localhost:9080")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req, _ := http.NewRequest(http.MethodGet, "http://localhost:9080"+path, nil)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	return conn, br, resp
}

func TestWaf_UpgradeAndSSEThroughReverseProxy(t *testing.T) {
	for _, mode := range []struct{ name, rules string }{
		{"phase3_passthrough", upgradeRulesPhase3},
		{"phase3_and_phase4_inspect", upgradeRulesPhase3And4},
	} {
		t.Run(mode.name, func(t *testing.T) {
			gotFirst := make(chan struct{})
			backend := upgradeBackend(t, gotFirst)
			initUpgradeCaddy(t, backend.URL, mode.rules)

			t.Run("websocket_upgrade", func(t *testing.T) {
				conn, br, resp := dialCaddyUpgrade(t, "/ws")
				if resp.StatusCode != http.StatusSwitchingProtocols {
					t.Fatalf("status %d, want 101: the upgrade did not pass the WAF", resp.StatusCode)
				}
				if _, err := io.WriteString(conn, "ping\n"); err != nil {
					t.Fatal(err)
				}
				got, err := br.ReadString('\n')
				if err != nil || got != "echo: ping\n" {
					t.Fatalf("echo over the upgraded connection: %q, %v", got, err)
				}
			})

			t.Run("upgrade_blocked_by_phase3", func(t *testing.T) {
				_, _, resp := dialCaddyUpgrade(t, "/ws-evil")
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status %d, want 403: a Phase 3 rule must refuse the upgrade", resp.StatusCode)
				}
				if resp.Header.Get("Upgrade") != "" || resp.Header.Get("X-Evil") != "" {
					t.Fatalf("upstream headers leaked into the block response: %v", resp.Header)
				}
				if !strings.Contains(string(body), "Request blocked by WAF") {
					t.Fatalf("body %q is not the block response", body)
				}
			})

			t.Run("sse_stream", func(t *testing.T) {
				resp, err := http.Get("http://localhost:9080/events")
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				br := bufio.NewReader(resp.Body)
				first := make(chan string, 1)
				go func() {
					var sb strings.Builder
					for {
						line, err := br.ReadString('\n')
						sb.WriteString(line)
						if err != nil || line == "\n" {
							first <- sb.String()
							return
						}
					}
				}()
				select {
				case got := <-first:
					if got != "data: first\n\n" {
						t.Fatalf("first event %q", got)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("the first event did not arrive while the stream was open: the flush was dropped")
				}
				close(gotFirst)
				rest, _ := io.ReadAll(br)
				if string(rest) != "data: second\n\n" {
					t.Fatalf("rest of the stream %q", rest)
				}
			})
		})
	}
}
