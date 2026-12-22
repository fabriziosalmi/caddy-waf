package caddywaf

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// Caddy hands handlers writers that wrap net/http's own (IdleTimeoutWriter,
// the access log recorder). They offer FlushError and Unwrap but neither
// Flush nor Hijack, and http.ResponseController reaches the connection
// through Unwrap. The recorder used to look only for http.Flusher and had no
// Hijack and no Unwrap, so behind the WAF every flush was dropped (#282) and
// every WebSocket upgrade failed with http.ErrNotSupported (#281).

// connWriter is the innermost writer: it records what reaches it and can be
// hijacked, like net/http's response.
type connWriter struct {
	*httptest.ResponseRecorder
	hijacks int
	flushes int
	status  int      // Last status forwarded here; zero if none was.
	server  net.Conn // The end handed to whoever hijacks.
	client  net.Conn // The other end, for the test.
}

func newConnWriter() *connWriter {
	s, c := net.Pipe()
	return &connWriter{ResponseRecorder: httptest.NewRecorder(), server: s, client: c}
}

func (w *connWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseRecorder.WriteHeader(code)
}

func (w *connWriter) Flush() {
	w.flushes++
	w.ResponseRecorder.Flush()
}

func (w *connWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacks++
	return w.server, bufio.NewReadWriter(bufio.NewReader(w.server), bufio.NewWriter(w.server)), nil
}

func (w *connWriter) close() {
	_ = w.server.Close()
	_ = w.client.Close()
}

// caddyStyleWriter wraps connWriter the way Caddy's writers do: FlushError
// and Unwrap only. Its method set has no Flush and no Hijack.
type caddyStyleWriter struct {
	http.ResponseWriter
	inner       *connWriter
	flushErrors int
}

func newCaddyStyleWriter() *caddyStyleWriter {
	inner := newConnWriter()
	return &caddyStyleWriter{ResponseWriter: inner, inner: inner}
}

func (w *caddyStyleWriter) FlushError() error {
	w.flushErrors++
	return http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *caddyStyleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func TestCaddyStyleWriterHasNoFlushOrHijack(t *testing.T) {
	var w http.ResponseWriter = newCaddyStyleWriter()
	_, isFlusher := w.(http.Flusher)
	_, isHijacker := w.(http.Hijacker)
	require.False(t, isFlusher, "the test writer must not offer Flush, or it does not mimic Caddy")
	require.False(t, isHijacker, "the test writer must not offer Hijack, or it does not mimic Caddy")
}

func TestFlushReachesCaddyStyleWriter(t *testing.T) {
	for _, mode := range []struct {
		name    string
		inspect bool
	}{{"passthrough", false}, {"inspect", true}} {
		t.Run(mode.name, func(t *testing.T) {
			cw := newCaddyStyleWriter()
			defer cw.inner.close()
			rec := NewResponseRecorderWithLimit(cw, 0, mode.inspect)
			rec.Header().Set("Content-Type", "text/event-stream")
			rec.WriteHeader(http.StatusOK)
			_, err := rec.Write([]byte("data: one\n\n"))
			require.NoError(t, err)

			require.NoError(t, http.NewResponseController(rec).Flush())
			assert.Equal(t, 1, cw.flushErrors, "the flush must reach Caddy's FlushError")
			assert.Equal(t, 1, cw.inner.flushes, "the flush must reach the connection")
			assert.Equal(t, http.StatusOK, cw.inner.status)
			assert.Equal(t, "data: one\n\n", cw.inner.Body.String(), "the event must be on the wire after the flush")

			// The plain http.Flusher entry point forwards too.
			_, err = rec.Write([]byte("data: two\n\n"))
			require.NoError(t, err)
			rec.Flush()
			assert.Equal(t, 2, cw.inner.flushes)
			assert.Equal(t, "data: one\n\ndata: two\n\n", cw.inner.Body.String())
		})
	}
}

func TestBlockedResponseIsNotFlushed(t *testing.T) {
	for _, mode := range []struct {
		name    string
		inspect bool
	}{{"passthrough", false}, {"inspect", true}} {
		t.Run(mode.name, func(t *testing.T) {
			cw := newCaddyStyleWriter()
			defer cw.inner.close()
			rec := NewResponseRecorderWithLimit(cw, 0, mode.inspect)
			rec.block(http.StatusForbidden, "test")

			err := http.NewResponseController(rec).Flush()
			assert.ErrorIs(t, err, errResponseBlocked)
			rec.Flush()
			assert.Zero(t, cw.flushErrors, "a blocked response must not be flushed")
			assert.Zero(t, cw.inner.flushes, "a blocked response must not be flushed")
			assert.Zero(t, cw.inner.status, "no status line may go out for a blocked response")
		})
	}
}

func TestHijackReachesCaddyStyleWriter(t *testing.T) {
	for _, mode := range []struct {
		name    string
		inspect bool
		phase3  bool
	}{
		{"passthrough", false, false},
		{"passthrough_with_phase3", false, true},
		{"inspect", true, false},
		{"inspect_with_phase3", true, true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cw := newCaddyStyleWriter()
			defer cw.inner.close()
			rec := NewResponseRecorderWithLimit(cw, 0, mode.inspect)
			phase3Runs := 0
			if mode.phase3 {
				rec.headerCheck = func() { phase3Runs++ }
			}

			// What reverse_proxy does for an upgrade: 101, then hijack.
			rec.Header().Set("Upgrade", "websocket")
			rec.Header().Set("Connection", "Upgrade")
			rec.WriteHeader(http.StatusSwitchingProtocols)
			conn, brw, err := http.NewResponseController(rec).Hijack()
			require.NoError(t, err, "the upgrade must be able to take over the connection")
			require.NotNil(t, conn)
			require.NotNil(t, brw)

			assert.Equal(t, 1, cw.inner.hijacks)
			assert.Equal(t, http.StatusSwitchingProtocols, cw.inner.status, "the 101 must go out before the takeover")
			if mode.phase3 {
				assert.Equal(t, 1, phase3Runs, "Phase 3 must see the 101 exactly once")
			}
			assert.True(t, rec.Hijacked())
			assert.True(t, rec.Partial(), "Phase 4 must not treat an upgraded connection as vetted")
			assert.True(t, rec.passthrough, "nothing may be buffered after the takeover")
		})
	}
}

// A Phase 3 block refuses the upgrade before the connection changes hands.
// This also pins that Unwrap cannot be used to go around the recorder: without
// the recorder's own Hijack, http.ResponseController would unwrap to the
// writer underneath and hijack it without Phase 3.
func TestHijackRefusedWhenPhase3Blocks(t *testing.T) {
	for _, mode := range []struct {
		name        string
		inspect     bool
		writeStatus bool
	}{
		{"passthrough", false, true},
		{"inspect", true, true},
		{"passthrough_no_status", false, false},
		{"inspect_no_status", true, false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			cw := newCaddyStyleWriter()
			defer cw.inner.close()
			rec := NewResponseRecorderWithLimit(cw, 0, mode.inspect)
			rec.headerCheck = func() { rec.block(http.StatusForbidden, "test") }

			if mode.writeStatus {
				rec.WriteHeader(http.StatusSwitchingProtocols)
			}
			conn, brw, err := http.NewResponseController(rec).Hijack()
			assert.ErrorIs(t, err, errResponseBlocked)
			assert.Nil(t, conn)
			assert.Nil(t, brw)
			assert.Zero(t, cw.inner.hijacks, "the inner Hijack must never be called for a blocked response")
			assert.Zero(t, cw.inner.status, "the 101 must not reach the client")
			assert.False(t, rec.Hijacked())
			assert.False(t, rec.headerSent, "ServeHTTP must still be able to write the block response")
		})
	}
}

// Through ServeHTTP: a Phase 3 rule that matches the upgrade response's
// headers turns it into the block response, and the connection is never
// handed over.
func TestServeHTTPUpgradeBlockedByPhase3(t *testing.T) {
	for _, mode := range []struct {
		name   string
		phase4 bool
	}{{"passthrough", false}, {"inspect", true}} {
		t.Run(mode.name, func(t *testing.T) {
			m := responsePhaseMiddleware(true, mode.phase4, false, nil)
			cw := newCaddyStyleWriter()
			defer cw.inner.close()
			req := httptest.NewRequest(http.MethodGet, "/ws", nil)
			req.RemoteAddr = localIP

			var hijackErr error
			up := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("X-Response-Header", "evil")
				w.Header().Set("Upgrade", "websocket")
				w.Header().Set("Connection", "Upgrade")
				w.WriteHeader(http.StatusSwitchingProtocols)
				_, _, hijackErr = http.NewResponseController(w).Hijack()
				return nil
			})
			require.NoError(t, m.ServeHTTP(cw, req, up))

			assert.ErrorIs(t, hijackErr, errResponseBlocked)
			assert.Zero(t, cw.inner.hijacks, "a blocked upgrade must not take over the connection")
			res := cw.inner.Result()
			assertOnlyBlockResponse(t, res.StatusCode, res.Header, cw.inner.Body.String(), nil)
			assert.Empty(t, res.Header.Get("Upgrade"), "upstream upgrade header leaked")
			assert.Equal(t, int64(1), m.blockedRequests.Load())
		})
	}
}

// After an upgrade Phase 4 has nothing to inspect, and the log says so
// instead of claiming the body outgrew the inspection limit.
func TestServeHTTPUpgradeSkipsPhase4WithAccurateLog(t *testing.T) {
	m := responsePhaseMiddleware(false, true, true, nil)
	core, logs := observer.New(zapcore.InfoLevel)
	m.logger = zap.New(core)
	cw := newCaddyStyleWriter()
	defer cw.inner.close()
	req := httptest.NewRequest(http.MethodGet, "/ws", nil)
	req.RemoteAddr = localIP

	up := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusSwitchingProtocols)
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return err
		}
		// Bytes on the upgraded connection are not HTTP; the Phase 4 rule
		// would match them if they were still scored.
		go func() { _, _ = io.Copy(io.Discard, cw.inner.client) }()
		_, err = conn.Write([]byte(upstreamSecretBody))
		return err
	})
	require.NoError(t, m.ServeHTTP(cw, req, up))

	assert.Equal(t, 1, cw.inner.hijacks)
	assert.Equal(t, http.StatusSwitchingProtocols, cw.inner.status)
	assert.Equal(t, int64(0), m.blockedRequests.Load())
	assert.Equal(t, int64(1), m.allowedRequests.Load())
	assert.Equal(t, 1, logs.FilterMessageSnippet("upgraded").Len(), "the log must say the connection was upgraded")
	assert.Zero(t, logs.FilterMessageSnippet("inspection limit").Len(), "an upgrade did not exceed any limit")
}

// errors.Is must still recognise ErrNotSupported from a writer that cannot be
// hijacked at all, so reverse_proxy keeps logging the real cause.
func TestHijackOnUnhijackableWriterReportsNotSupported(t *testing.T) {
	rec := NewResponseRecorderWithLimit(httptest.NewRecorder(), 0, false)
	rec.WriteHeader(http.StatusSwitchingProtocols)
	_, _, err := http.NewResponseController(rec).Hijack()
	assert.True(t, errors.Is(err, http.ErrNotSupported), "got %v", err)
	assert.False(t, rec.Hijacked())
}
