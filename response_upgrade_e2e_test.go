package caddywaf

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// End to end over real TCP: a net/http server, the WAF behind a writer shaped
// like Caddy's (FlushError and Unwrap, no Flush, no Hijack), and upstreams that
// do what reverse_proxy does for a WebSocket upgrade and for an SSE stream.

// caddyWrap is the writer Caddy puts between net/http and its handlers, reduced
// to the part that matters here.
type caddyWrap struct{ http.ResponseWriter }

func (w caddyWrap) FlushError() error           { return http.NewResponseController(w.ResponseWriter).Flush() }
func (w caddyWrap) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func wafTestServer(t *testing.T, m *Middleware, up caddyhttp.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = localIP
		_ = m.ServeHTTP(caddyWrap{w}, r, up)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// upgradeEcho answers like reverse_proxy does for an upgrade: copy the
// upgrade headers, write 101, take over the connection through
// http.ResponseController, then relay. Here the relay echoes lines.
func upgradeEcho(evil bool) caddyhttp.Handler {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		if evil {
			w.Header().Set("X-Response-Header", "evil")
		}
		w.Header().Set("Upgrade", "websocket")
		w.Header().Set("Connection", "Upgrade")
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for {
			line, err := brw.ReadString('\n')
			if err != nil {
				return nil
			}
			if _, err := brw.WriteString("echo: " + line); err != nil {
				return nil
			}
			if err := brw.Flush(); err != nil {
				return nil
			}
		}
	})
}

func dialUpgrade(t *testing.T, srv *httptest.Server) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/ws", nil)
	require.NoError(t, err)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	require.NoError(t, req.Write(conn))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	require.NoError(t, err)
	return conn, br, resp
}

var e2eModes = []struct {
	name           string
	phase3, phase4 bool
}{
	{"no_response_rules", false, false},
	{"phase3_passthrough", true, false},
	{"phase4_inspect", false, true},
	{"phase3_and_phase4_inspect", true, true},
}

func TestE2EWebSocketUpgradeThroughWAF(t *testing.T) {
	for _, mode := range e2eModes {
		t.Run(mode.name, func(t *testing.T) {
			// The Phase 4 rule would match "SECRET"; it never sees the
			// upgraded stream.
			m := responsePhaseMiddleware(mode.phase3, mode.phase4, true, nil)
			srv := wafTestServer(t, m, upgradeEcho(false))

			conn, br, resp := dialUpgrade(t, srv)
			require.Equal(t, http.StatusSwitchingProtocols, resp.StatusCode, "the upgrade must succeed behind the WAF")
			assert.Equal(t, "websocket", resp.Header.Get("Upgrade"))

			for _, msg := range []string{"ping", "SECRET"} {
				_, err := io.WriteString(conn, msg+"\n")
				require.NoError(t, err)
				got, err := br.ReadString('\n')
				require.NoError(t, err)
				assert.Equal(t, "echo: "+msg+"\n", got)
			}
		})
	}
}

func TestE2EWebSocketUpgradeBlockedByPhase3(t *testing.T) {
	for _, mode := range []struct {
		name   string
		phase4 bool
	}{{"passthrough", false}, {"inspect", true}} {
		t.Run(mode.name, func(t *testing.T) {
			m := responsePhaseMiddleware(true, mode.phase4, false, nil)
			srv := wafTestServer(t, m, upgradeEcho(true))

			_, _, resp := dialUpgrade(t, srv)
			body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
			require.NoError(t, err)
			assertOnlyBlockResponse(t, resp.StatusCode, resp.Header, string(body), nil)
			assert.Empty(t, resp.Header.Get("Upgrade"))
		})
	}
}

// The first event of an SSE stream must reach the client while the upstream
// is still running. A dropped flush leaves it in net/http's buffer until the
// handler returns. This upstream sends its second event only once the client
// confirmed the first; if that confirmation does not come in time it sends a
// marker event instead, and the test fails on it.
func TestE2ESSEStreamsThroughWAF(t *testing.T) {
	for _, mode := range e2eModes {
		t.Run(mode.name, func(t *testing.T) {
			m := responsePhaseMiddleware(mode.phase3, mode.phase4, false, nil)
			clientGotFirst := make(chan struct{})
			up := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "data: first\n\n")
				if err := http.NewResponseController(w).Flush(); err != nil {
					return err
				}
				select {
				case <-clientGotFirst:
					_, _ = io.WriteString(w, "data: second\n\n")
				case <-time.After(3 * time.Second):
					// The client never saw the first event while the stream
					// was open: the flush did not reach the wire.
					_, _ = io.WriteString(w, "data: flush-was-dropped\n\n")
				}
				return nil
			})
			srv := wafTestServer(t, m, up)

			resp, err := srv.Client().Get(srv.URL + "/events")
			require.NoError(t, err)
			defer resp.Body.Close()
			require.Equal(t, http.StatusOK, resp.StatusCode)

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
				assert.Equal(t, "data: first\n\n", got)
			case <-time.After(2 * time.Second):
				t.Fatal("the first event did not reach the client while the stream was open: the flush was dropped")
			}
			close(clientGotFirst)

			rest, err := io.ReadAll(br)
			if !errors.Is(err, io.EOF) {
				require.NoError(t, err)
			}
			assert.Equal(t, "data: second\n\n", string(rest))
		})
	}
}
