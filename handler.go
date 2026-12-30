package caddywaf

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type (
	ContextKeyLogId string
	ContextKeyRule  string
)

// ServeHTTP implements caddyhttp.Handler.
// handler.go
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	logID := uuid.New().String()
	reqStart := time.Now()
	defer func() { m.observeLatency(time.Since(reqStart).Seconds()) }()

	// The response recorder, once the request reaches the upstream. Declared
	// here so the panic recovery below can see it.
	var recorder *responseRecorder

	// Add panic recovery to catch and log panics
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				// Caddy's way to abort a response mid-stream (reverse_proxy panics
				// with it when a write to the client fails). When the upstream gave
				// up because a response-phase rule refused its output, nothing of
				// it reached the client and the block response still goes out.
				// Otherwise the abort propagates: writing a 500 here would append
				// it to a response the client is already reading.
				if recorder != nil && recorder.blocked && !recorder.headerSent {
					m.writeResponseBlock(w, recorder, logID)
					return
				}
				panic(rec)
			}
			m.logger.Error("PANIC in ServeHTTP",
				zap.String("log_id", logID),
				zap.Any("panic", rec),
				zap.Stack("stack"),
			)
			// Return 500 error to client
			w.WriteHeader(http.StatusInternalServerError)
			if _, err := w.Write([]byte("Internal Server Error")); err != nil {
				m.logger.Error(err.Error(),
					zap.String("log_id", logID),
					zap.Any("panic", rec),
					zap.Stack("stack"),
				)
				return
			}
		}
	}()

	m.logRequestStart(r, logID)

	// Propagate log ID within the request context for logging
	ctx := context.WithValue(r.Context(), ContextKeyLogId("logID"), logID)
	r = r.WithContext(ctx)

	// Expose the log ID to Caddy's replacer so it can be referenced in access logs
	// as {http.vars.waf_log_id}, allowing correlation between WAF and access logs.
	caddyhttp.SetVar(r.Context(), "waf_log_id", logID)

	// Resolve the real client IP once, under the trusted_proxies boundary, and
	// carry it in context so the rate limiter, GeoIP/ASN checks and the
	// REMOTE_IP rule target all agree on one value.
	r = r.WithContext(context.WithValue(r.Context(), clientIPKey{}, m.resolveClientIP(r)))

	// Buffer the request body once, up front, when a rule will read it. Reading
	// r.Body during rule extraction consumes it, so the request handed to next
	// would see an empty body and every POST with a body failed with a 502
	// (#156). Capturing it here, on the request that flows downstream, into the
	// context and reading it from there during extraction keeps the body intact
	// for the upstream.
	if m.hasRequestBodyRules() {
		r = m.captureRequestBody(r)
	}

	m.incrementTotalRequestsMetric()

	// Initialize WAF state for this request
	state := m.initializeWAFState()

	// Fail closed on an oversize request body when the operator opted in: only the
	// inspection window was scanned, so forwarding the un-inspected tail would let
	// a payload placed past the window evade body rules. Off by default so large
	// legitimate bodies keep streaming.
	if m.BlockOversizeRequestBody {
		if overflow, _ := r.Context().Value(bodyOverflowKey{}).(bool); overflow {
			m.blockRequest(w, r, state, http.StatusRequestEntityTooLarge, "oversize_request_body", "",
				zap.Int64("max_request_body_size", m.MaxRequestBodySize))
			m.logRequestCompletion(logID, state)
			return nil
		}
	}

	// Phase 1: Pre-request checks and blocking
	if m.isPhaseBlocked(w, r, 1, state) {
		return nil // Request blocked, short-circuit
	}

	// Phase 2: Request analysis and blocking
	if m.isPhaseBlocked(w, r, 2, state) {
		return nil // Request blocked, short-circuit
	}

	// Serve the metrics document before touching the upstream.
	//
	// This check used to sit after next.ServeHTTP, which only appeared to work:
	// the recorder buffered unconditionally, so the upstream's body went into a
	// buffer that the metrics path never copied out, and the JSON came back
	// clean by accident. Once the recorder became a pass-through when no Phase 4
	// rule is loaded (v0.3.4), the upstream body started going straight to the
	// client with the metrics JSON appended after it -- a corrupt response
	// served as application/json. It also called the upstream for every scrape,
	// which is work no one asked for.
	//
	// It sits after Phase 1 and 2 on purpose: the IP blacklist, the rate limiter
	// and the request rules still apply, so the endpoint can be protected.
	if m.isPrometheusRequest(r) && m.internalEndpointAllowed(r) {
		m.incrementAllowedRequestsMetric()
		m.logRequestCompletion(logID, state)
		return m.handlePrometheusRequest(w, r)
	}

	if m.isDashboardRequest(r) && m.internalEndpointAllowed(r) {
		m.incrementAllowedRequestsMetric()
		m.logRequestCompletion(logID, state)
		return m.serveDashboard(w, r)
	}

	if m.isMetricsRequest(r) && m.internalEndpointAllowed(r) {
		m.incrementAllowedRequestsMetric()
		m.logRequestCompletion(logID, state)
		return m.handleMetricsRequest(w, r)
	}

	// Response capture and processing. The body is only buffered when Phase 4
	// rules exist to inspect it, and never past MaxResponseBodySize, so a large
	// or streaming upstream response cannot drive the process out of memory.
	recorder = NewResponseRecorderWithLimit(w, m.MaxResponseBodySize, m.hasResponseBodyRules())

	// Phase 3: Response Header analysis. It runs when the upstream's status line
	// is about to go out (see responseRecorder.commitHeader), so a block decided
	// on the headers is still in time: before this, Phase 3 ran after the
	// upstream returned, when a streamed response was already on the wire.
	if m.hasResponseHeaderRules() {
		recorder.headerCheck = func() { m.isPhaseBlocked(recorder, r, 3, state) }
	}
	if recorder.headerCheck != nil || m.hasResponseBodyRules() {
		// A response-phase block drops every header the upstream set; keep what
		// was there before it ran (headers set by earlier handlers).
		recorder.preHeader = w.Header().Clone()
	}

	err := next.ServeHTTP(recorder, r)

	// Phase 3 for a response the upstream never committed (it wrote nothing),
	// or that the recorder still holds in inspect mode. A no-op if it ran.
	recorder.checkHeaders()

	// Phase 4: Response Body analysis (if not already blocked)
	if !recorder.blocked {
		m.handleResponseBodyPhase(recorder, r, state)
	}

	if recorder.blocked {
		// blockRequest already counted this block and left the response to us:
		// exactly one block response, with none of the upstream's headers or
		// body (or an abort, if part of the upstream's response already left).
		m.writeResponseBlock(w, recorder, logID)
		m.logRequestCompletion(logID, state)
		return nil
	}

	m.incrementAllowedRequestsMetric()
	m.copyResponse(w, recorder, r)
	m.logRequestCompletion(logID, state)

	return err // Return any error from the next handler
}

// dispatchRuleMatch applies a matched rule via processRuleMatch. In the response
// phases (3/4) it passes the response recorder as the writer so a response-phase
// block records against it; otherwise it uses the original writer. It returns
// processRuleMatch's shouldContinue value. Extracted from handlePhase to keep
// that function's control flow within reach.
func (m *Middleware) dispatchRuleMatch(w http.ResponseWriter, r *http.Request, rule *Rule, target, value string, phase int, state *WAFState) bool {
	if phase == 3 || phase == 4 {
		if recorder, ok := w.(*responseRecorder); ok {
			return m.processRuleMatch(recorder, r, rule, target, value, state)
		}
	}
	return m.processRuleMatch(w, r, rule, target, value, state)
}

// isPhaseBlocked encapsulates the phase handling and blocking check logic.
func (m *Middleware) isPhaseBlocked(w http.ResponseWriter, r *http.Request, phase int, state *WAFState) bool {
	m.handlePhase(w, r, phase, state)

	if state.Blocked {
		// blockRequest already counted this block.

		// IMPORTANT: Log the block event with details
		m.logger.Warn("Request blocked in phase evaluation",
			zap.Int("phase", phase),
			zap.Int("status_code", state.StatusCode),
			zap.Int("total_score", state.TotalScore),
			zap.Int("anomaly_threshold", m.AnomalyThreshold),
		)

		// Only write the status if not already written
		if !state.ResponseWritten {
			w.WriteHeader(state.StatusCode)
			state.ResponseWritten = true
		}

		return true
	}

	return false
}

// logRequestStart logs the start of WAF evaluation.
func (m *Middleware) logRequestStart(r *http.Request, logID string) {
	m.logger.Info("WAF request evaluation started",
		zap.String("log_id", logID),
		zap.String("method", r.Method),
		zap.String("uri", r.RequestURI),
		zap.String("remote_address", r.RemoteAddr),
		zap.String("user_agent", r.UserAgent()),
	)
}

// incrementTotalRequestsMetric increments the total requests metric.
func (m *Middleware) incrementTotalRequestsMetric() {
	m.totalRequests.Add(1)
}

// initializeWAFState initializes the WAF state.
func (m *Middleware) initializeWAFState() *WAFState {
	return &WAFState{
		TotalScore:      0,
		Blocked:         false,
		StatusCode:      http.StatusOK,
		ResponseWritten: false,
	}
}

// getLogID extracts the logID from the request context.
func getLogID(ctx context.Context) string {
	if logID, ok := ctx.Value(ContextKeyLogId("logID")).(string); ok {
		return logID
	}
	return "unknown"
}

// hasResponseBodyRules reports whether any Phase 4 rule is configured. When
// none is, the response body never has to be held in memory at all.
func (m *Middleware) hasResponseBodyRules() bool {
	return len(m.phaseRules(4)) > 0
}

// hasResponseHeaderRules reports whether any Phase 3 rule is configured. When
// none is, the response's status line is forwarded as soon as the upstream
// writes it, exactly as without the WAF.
func (m *Middleware) hasResponseHeaderRules() bool {
	return len(m.phaseRules(3)) > 0
}

// phaseRules returns the rules of one phase. ReloadConfig and Shutdown replace
// m.Rules under m.mu, so it is read under the lock; the slice it returns stays
// valid for the caller after a replacement.
func (m *Middleware) phaseRules(phase int) []Rule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.Rules[phase]
}

// hasRequestBodyRules reports whether any request-phase rule reads the request
// body (a BODY / REQUEST_BODY target, or a JSON_PATH: target). When none do,
// ServeHTTP leaves the body untouched so it streams straight through.
func (m *Middleware) hasRequestBodyRules() bool {
	for _, phase := range []int{1, 2, 3} {
		for _, rule := range m.phaseRules(phase) {
			for _, t := range rule.Targets {
				u := strings.ToUpper(strings.TrimSpace(t))
				// FILE_NAME and FILE_MIME_TYPE read the multipart parts from the
				// buffered body too.
				if u == "BODY" || u == "REQUEST_BODY" || strings.HasPrefix(u, "JSON_PATH:") ||
					u == TargetFileName || u == TargetFileMIMEType {
					return true
				}
			}
		}
	}
	return false
}

// captureRequestBody buffers the request body once and stashes the inspection
// window in the request context, so rule extraction reads it without draining
// r.Body -- the body the upstream still needs.
//
// A body within the inspection limit is handed downstream fully re-readable
// (bytes.Reader) with GetBody set, so the upstream and its retries get the exact
// bytes. A body larger than the limit is forwarded whole -- the buffered prefix
// followed by the un-read remainder -- while only the prefix is inspected;
// GetBody is left unset because that tail is a one-shot stream. Either way the
// upstream receives the complete body, which the previous restore did not.
func (m *Middleware) captureRequestBody(r *http.Request) *http.Request {
	if r.Body == nil || r.Body == http.NoBody {
		return r
	}
	limit := m.MaxRequestBodySize
	if limit <= 0 {
		limit = 10 * 1024 * 1024 // 10MB, matching the extractor default
	}
	buf, overflow, err := bufferRequestBody(r, limit)
	if err != nil {
		m.logger.Warn("Failed to buffer request body; leaving it untouched", zap.Error(err))
		return r
	}
	if overflow {
		// The body is larger than the inspection window, so only its prefix is
		// scanned. Always surface it; ServeHTTP blocks the request only when the
		// operator set block_oversize_request_body.
		m.logger.Warn("Request body exceeds inspection window; only the first bytes are inspected",
			zap.Int64("max_request_body_size", limit),
			zap.Bool("block_oversize_request_body", m.BlockOversizeRequestBody))
		r = r.WithContext(context.WithValue(r.Context(), bodyOverflowKey{}, true))
	}
	return r.WithContext(context.WithValue(r.Context(), bodyBufferKey{}, buf))
}

// handleResponseBodyPhase processes Phase 4 (response body).
func (m *Middleware) handleResponseBodyPhase(recorder *responseRecorder, r *http.Request, state *WAFState) {
	logID := getLogID(r.Context())
	if logID == "unknown" {
		m.logger.Error("Log ID missing in context")
		return
	}

	// The module was unloaded while the upstream answered: the request was
	// inspected in full before it reached the upstream, and the rules are gone.
	m.releaseMu.RLock()
	defer m.releaseMu.RUnlock()
	if m.released {
		return
	}

	// Check if rules exist for Phase 4 before iterating
	rules := m.phaseRules(4)
	if len(rules) == 0 {
		m.logger.Debug("No rules found for Phase 4")
		return
	}

	// An upgraded connection (WebSocket, for one) left HTTP when the upstream
	// took it over: there is no response body to inspect.
	if recorder.Hijacked() {
		m.logger.Info("Connection was upgraded to another protocol; Phase 4 rules do not apply to it",
			zap.String("log_id", logID),
			zap.Int("status_code", recorder.StatusCode()),
		)
		return
	}

	// If the recorder had to release bytes early the response is already partly
	// on the wire, so it can no longer be blocked. Say so rather than scoring a
	// truncated body and pretending the response was vetted.
	if recorder.Partial() {
		m.logger.Warn("Response body exceeded the WAF inspection limit; Phase 4 rules were not applied",
			zap.String("log_id", logID),
			zap.Int64("max_response_body_size", recorder.limit),
		)
		return
	}

	// No need to check if recorder.body is nil here, it's always initialized in NewResponseRecorder
	body := recorder.BodyString()
	m.logger.Debug("Response body captured for Phase 4 analysis", zap.String("log_id", logID))

	for _, rule := range rules {
		if rule.regex.MatchString(body) {
			if m.processRuleMatch(recorder, r, &rule, "RESPONSE_BODY", body, state) { // Pass RESPONSE_BODY as target
				return
			}
		}
	}
}

// incrementBlockedRequestsMetric increments the blocked requests metric.
func (m *Middleware) incrementBlockedRequestsMetric() {
	m.blockedRequests.Add(1)
}

// incrementAllowedRequestsMetric increments the allowed requests metric.
func (m *Middleware) incrementAllowedRequestsMetric() {
	m.allowedRequests.Add(1)
}

// isMetricsRequest checks if it's a metrics request.
func (m *Middleware) isMetricsRequest(r *http.Request) bool {
	return m.MetricsEndpoint != "" && r.URL.Path == m.MetricsEndpoint
}

// logRequestCompletion logs the completion of WAF evaluation.
func (m *Middleware) logRequestCompletion(logID string, state *WAFState) {
	m.logger.Info("WAF request evaluation completed",
		zap.String("log_id", logID),
		zap.Int("total_score", state.TotalScore),
		zap.Int("advisory_score", state.AdvisoryScore),
		zap.Bool("blocked", state.Blocked),
		zap.Int("status_code", state.StatusCode),
	)
}

// copyResponse copies the captured response body from the recorder to the original writer.
// Headers and status code are already on w because the recorder delegates Header() and
// WriteHeader() directly to the underlying ResponseWriter, so only the body needs copying.
func (m *Middleware) copyResponse(w http.ResponseWriter, recorder *responseRecorder, r *http.Request) {
	// A recorder in pass-through mode already delivered every byte as it was
	// produced; copying the retained prefix again would duplicate it.
	if recorder.passthrough {
		return
	}

	logID := getLogID(r.Context())
	if logID == "unknown" {
		m.logger.Error("Log ID not found in context during response copy")
	}
	// In inspect mode the recorder held the status until now so a Phase 3/4 block
	// could still replace the response; forward the (unblocked) status before
	// the body.
	if !recorder.commitHeader(recorder.StatusCode()) {
		return
	}
	_, err := w.Write(recorder.body.Bytes())
	if err != nil {
		m.logger.Error("Failed to write recorded response body to client", zap.Error(err), zap.String("log_id", logID))
	}
}

func (m *Middleware) handlePhase(w http.ResponseWriter, r *http.Request, phase int, state *WAFState) {
	// m.logger.Debug(msg, fields...) heap-allocates the []zap.Field slice on
	// every call regardless of level (Go builds the variadic before the call),
	// so the per-phase / per-rule / per-target Debug logs below are guarded by
	// a single level check instead of paying that allocation when debug is off,
	// which is the default (#240). Output is unchanged when debug is enabled.
	debugOn := m.logger.Core().Enabled(zapcore.DebugLevel)

	// Shutdown releases the rules and the lists once the phases in progress end.
	// A request phase that starts after it refuses the request: with the rules
	// gone it would otherwise pass unchecked. A response phase has nothing left
	// to do, the request having been inspected in full before the upstream.
	m.releaseMu.RLock()
	defer m.releaseMu.RUnlock()
	if m.released {
		if phase <= 2 {
			m.blockRequest(w, r, state, http.StatusServiceUnavailable, "module_unloaded", "",
				zap.Int("phase", phase))
		}
		return
	}

	if debugOn {
		m.logger.Debug("Starting phase evaluation",
			zap.Int("phase", phase),
			zap.String("source_ip", r.RemoteAddr),
			zap.String("user_agent", r.UserAgent()),
		)
	}

	if phase == 1 {
		// A whitelisted peer is exempt from the IP-reputation controls: the IP
		// blacklist, the country allow/block lists and the ASN filter. It is NOT
		// exempt from the DNS blacklist (which is about the requested host, not
		// who is asking), the rate limiter, or the rule engine -- those still
		// apply. See issue #137: the case this solves is a private address being
		// blocked by whitelist_countries because it has no geolocation, and the
		// answer to that is not to switch the WAF off for it.
		ipExempt := m.isIPWhitelisted(r.RemoteAddr)
		if ipExempt {
			m.logger.Debug("Peer address is whitelisted; skipping IP reputation checks",
				zap.String("remote_addr", r.RemoteAddr))
		}

		// IP blacklisting - the highest priority
		if debugOn {
			m.logger.Debug("Checking for IP blacklisting", zap.String("remote_addr", r.RemoteAddr))
		}
		// Check the peer address FIRST and unconditionally.
		//
		// This used to consult X-Forwarded-For *instead of* r.RemoteAddr
		// whenever the header was present, so a blacklisted client could send
		// any X-Forwarded-For value and skip the check entirely -- a one-header
		// bypass of the whole blacklist. The peer address is the only value a
		// client cannot forge, so it is always checked.
		//
		// The forwarded chain is checked as well, which can only ever block
		// more, never less. Note that a client can therefore blacklist itself
		// by forging a listed address; that is harmless. Deciding which
		// forwarded values to *trust* needs a trusted_proxies option and is
		// tracked in issue #94.
		//
		// Every X-Forwarded-For header line is read, not just the first: a
		// proxy such as HAProxy (option forwardfor) appends the real client as
		// a new line after any line the client sent, so reading only the first
		// line let a blacklisted client hide behind a forged header.
		// The hops are walked in place, without collecting them, so a long
		// header costs no allocation per hop.
		blacklistedHop := func() string {
			if m.isIPBlacklisted(r.RemoteAddr) {
				return r.RemoteAddr
			}
			for _, line := range r.Header.Values("X-Forwarded-For") {
				for line != "" {
					var hop string
					hop, line, _ = strings.Cut(line, ",")
					if hop = strings.TrimSpace(hop); hop != "" && m.isIPBlacklisted(hop) {
						return hop
					}
				}
			}
			return ""
		}

		if !ipExempt {
			if candidate := blacklistedHop(); candidate != "" {
				m.logger.Debug("Starting IP blacklist phase",
					zap.String("matched", candidate),
					zap.String("remote_addr", r.RemoteAddr),
				)
				m.blockRequest(w, r, state, http.StatusForbidden, "ip_blacklist", "ip_blacklist_rule",
					zap.String("message", "Request blocked by IP blacklist"),
				)
				return
			}
		}

		// DNS blacklisting
		if m.isDNSBlacklisted(r.Host) {
			m.logger.Debug("Starting DNS blacklist phase")
			m.blockRequest(w, r, state, http.StatusForbidden, "dns_blacklist", "dns_blacklist_rule",
				zap.String("message", "Request blocked by DNS blacklist"),
				zap.String("host", r.Host),
			)
			return
		}

		// Rate limiting
		if m.rateLimiter != nil {
			m.logger.Debug("Starting rate limiting phase")
			ip := m.clientIP(r) // XFF-aware under trusted_proxies (#94)
			path := r.URL.Path  // Get the request path
			if m.rateLimiter.isRateLimited(ip, path) {
				m.incrementRateLimiterBlockedRequestsMetric() // Increment the counter in the Middleware
				m.blockRequest(w, r, state, http.StatusTooManyRequests, "rate_limit", "rate_limit_rule",
					zap.String("message", "Request blocked by rate limit"),
				)
				return
			}
			m.logger.Debug("Rate limiting phase completed - not blocked")
		}

		// Whitelisting
		if m.CountryWhitelist.Enabled && !ipExempt {
			m.logger.Debug("Starting country whitelisting phase")
			clientIP := m.clientIP(r)
			allowed, err := m.isCountryInList(clientIP, m.CountryWhitelist.CountryList, m.CountryWhitelist.geoIP)
			if err != nil {
				m.logRequest(zapcore.ErrorLevel, "Failed to check country whitelist",
					r,
					zap.Error(err),
				)
				if m.GeoIPFailOpen {
					m.logger.Warn("GeoIP lookup failed (Whitelist); Failing OPEN")
				} else {
					m.blockRequest(w, r, state, http.StatusForbidden, "internal_error", "country_block_rule",
						zap.String("message", "Request blocked due to internal error"),
					)
					m.logger.Debug("Country whitelisting phase completed - blocked due to error")
					m.incrementGeoIPRequestsMetric(false) // Increment with false for error
					return
				}
			} else if !allowed {
				m.blockRequest(w, r, state, http.StatusForbidden, "country_block", "country_block_rule",
					zap.String("message", "Request blocked by country"))
				m.incrementGeoIPRequestsMetric(true) // Increment with true for blocked
				return
			}
			m.logger.Debug("Country whitelisting phase completed - not blocked")
			m.incrementGeoIPRequestsMetric(false) // Increment with false for no block
		}

		// ASN Blocking
		if m.BlockASNs.Enabled && !ipExempt {
			m.logger.Debug("Starting ASN blocking phase")
			clientIP := m.clientIP(r)
			blocked, err := m.geoIPHandler.IsASNInList(clientIP, m.BlockASNs.BlockedASNs, m.BlockASNs.geoIP)
			if err != nil {
				m.logRequest(zapcore.ErrorLevel, "Failed to check ASN blocking",
					r,
					zap.Error(err),
				)
				if m.GeoIPFailOpen {
					m.logger.Warn("ASN lookup failed; Failing OPEN")
				} else {
					m.blockRequest(w, r, state, http.StatusForbidden, "internal_error", "asn_block_rule",
						zap.String("message", "Request blocked due to internal error"),
					)
					m.logger.Debug("ASN blocking phase completed - blocked due to error")
					m.incrementGeoIPRequestsMetric(false) // Increment with false for error
					return
				}
			} else if blocked {
				asnInfo := m.geoIPHandler.GetASN(clientIP, m.BlockASNs.geoIP)
				m.blockRequest(w, r, state, http.StatusForbidden, "asn_block", "asn_block_rule",
					zap.String("message", "Request blocked by ASN"),
					zap.String("asn", asnInfo),
				)
				m.incrementGeoIPRequestsMetric(true) // Increment with true for blocked
				return
			}
			m.logger.Debug("ASN blocking phase completed - not blocked")
		}

		// Blacklisting
		if m.CountryBlacklist.Enabled && !ipExempt {
			m.logger.Debug("Starting country blacklisting phase")
			clientIP := m.clientIP(r)
			blocked, err := m.isCountryInList(clientIP, m.CountryBlacklist.CountryList, m.CountryBlacklist.geoIP)
			if err != nil {
				m.logRequest(zapcore.ErrorLevel, "Failed to check country blacklisting",
					r,
					zap.Error(err),
				)
				if m.GeoIPFailOpen {
					m.logger.Warn("GeoIP lookup failed (Blacklist); Failing OPEN")
				} else {
					m.blockRequest(w, r, state, http.StatusForbidden, "internal_error", "country_block_rule",
						zap.String("message", "Request blocked due to internal error"),
					)
					m.logger.Debug("Country blacklisting phase completed - blocked due to error")
					m.incrementGeoIPRequestsMetric(false) // Increment with false for error
					return
				}
			} else if blocked {
				m.blockRequest(w, r, state, http.StatusForbidden, "country_block", "country_block_rule",
					zap.String("message", "Request blocked by country"))
				m.incrementGeoIPRequestsMetric(true) // Increment with true for blocked
				return
			}
			m.logger.Debug("Country blacklisting phase completed - not blocked")
			m.incrementGeoIPRequestsMetric(false) // Increment with false for no block
		}
	}

	rules := m.phaseRules(phase)
	if rules == nil {
		if debugOn {
			m.logger.Debug("No rules found for phase", zap.Int("phase", phase))
		}
		// Don't block on empty rules. There may be no rules specified
		// return
	}

	if debugOn {
		m.logger.Debug("Starting rule evaluation for phase", zap.Int("phase", phase), zap.Int("rule_count", len(rules)))
	}

	// Cache extracted target values for the duration of this phase. Many rules
	// name the same target (e.g. HEADERS, URI, ARGS) and extraction is not free
	// -- the header concatenation especially. Extraction is deterministic for a
	// given request/recorder within a phase, so one lookup per distinct target
	// replaces one per rule (#115).
	type cachedValue struct {
		value string
		extra []string
		err   error
	}
	valueCache := make(map[string]cachedValue)
	extract := func(target string) (string, []string, error) {
		if cv, ok := valueCache[target]; ok {
			return cv.value, cv.extra, cv.err
		}
		var v string
		var x []string
		var e error
		if phase == 3 || phase == 4 {
			if recorder, ok := w.(*responseRecorder); ok {
				v, x, e = m.extractValues(target, r, recorder)
			} else {
				m.logger.Error("response recorder is not available in phase 3 or 4 when required")
				v, x, e = m.extractValues(target, r, nil)
			}
		} else {
			v, x, e = m.extractValues(target, r, nil)
		}
		valueCache[target] = cachedValue{value: v, extra: x, err: e}
		return v, x, e
	}

	for _, rule := range rules {
		if debugOn {
			m.logger.Debug("Processing rule", zap.String("rule_id", rule.ID), zap.Int("target_count", len(rule.Targets)))
		}

		// The rule ID is passed explicitly to every log/block call below via
		// rule.ID; nothing reads it back out of the request context, so we do not
		// wrap the request per rule (that cost a Request copy + context node for
		// every rule on the hot path).

		for _, target := range rule.Targets {
			// Use Check/Write so the zap.Field slice is not built on the hot path
			// (once per rule*target) when debug logging is disabled, which is the
			// default (info) level.
			if ce := m.logger.Check(zapcore.DebugLevel, "Extracting value for target"); ce != nil {
				ce.Write(zap.String("target", target), zap.String("rule_id", rule.ID))
			}
			value, extra, err := extract(target)
			if err != nil {
				if debugOn {
					m.logger.Debug("Failed to extract value for target, skipping rule for this target",
						zap.String("target", target),
						zap.String("rule_id", rule.ID),
						zap.Error(err),
					)
				}
				continue
			}

			// The extracted value is logged only at debug level. Redaction is
			// computed lazily inside each Check below so the default (info) hot
			// path pays nothing for it -- this runs once per rule*target,
			// including the common no-match case, so the saving is on every
			// benign request, not just matches.
			if ce := m.logger.Check(zapcore.DebugLevel, "Extracted value"); ce != nil {
				ce.Write(
					zap.String("rule_id", rule.ID),
					zap.String("target", target),
					zap.String("value", m.requestValueExtractor.RedactValueIfSensitive(target, value)),
				)
			}

			// Additive dual-match: test the raw value first, then a normalized
			// copy. Because raw is tested first, a rule that matches today cannot
			// stop matching; the normalized pass can only add coverage. The
			// nv != value guard means unencoded traffic pays no extra regex.
			//
			// The primary value is tested first, then each further value of the
			// target (another line of a repeated header, another value of a
			// repeated parameter or cookie, the cookies as sent). The first value
			// that matches is the one reported, and a rule still counts once per
			// target.
			matched := ruleMatchesValue(&rule, target, value)
			for i := 0; !matched && i < len(extra); i++ {
				if ruleMatchesValue(&rule, target, extra[i]) {
					matched = true
					value = extra[i]
				}
			}
			if matched {
				if ce := m.logger.Check(zapcore.DebugLevel, "Rule matched"); ce != nil {
					ce.Write(
						zap.String("rule_id", rule.ID),
						zap.String("target", target),
						zap.String("value", m.requestValueExtractor.RedactValueIfSensitive(target, value)),
					)
				}

				// Dispatch the match. In the response phases (3/4) the recorder is
				// the writer to record against; see dispatchRuleMatch.
				shouldContinue := m.dispatchRuleMatch(w, r, &rule, target, value, phase, state)

				// If processRuleMatch returned false or state is now blocked, stop processing
				if !shouldContinue || state.Blocked || state.ResponseWritten {
					m.logger.Debug("Rule evaluation stopping due to blocking or rule directive",
						zap.Int("phase", phase),
						zap.String("rule_id", rule.ID),
						zap.Bool("continue", shouldContinue),
						zap.Bool("blocked", state.Blocked),
					)

					return
				}
			} else {
				if ce := m.logger.Check(zapcore.DebugLevel, "Rule did not match"); ce != nil {
					ce.Write(
						zap.String("rule_id", rule.ID),
						zap.String("target", target),
						zap.String("value", m.requestValueExtractor.RedactValueIfSensitive(target, value)),
					)
				}
			}
		}
	}

	if debugOn {
		m.logger.Debug("Rule evaluation completed for phase", zap.Int("phase", phase))
	}

	if phase == 3 {
		m.logger.Debug("Starting response headers phase")
		if _, ok := w.(*responseRecorder); ok {
			m.logger.Debug("Response headers phase completed")
		}
	}

	if phase == 4 {
		m.logger.Debug("Starting response body phase")
		if _, ok := w.(*responseRecorder); ok {
			m.logger.Debug("Response body phase completed")
		}
	}

	if debugOn {
		m.logger.Debug("Completed phase evaluation",
			zap.Int("phase", phase),
			zap.Int("total_score", state.TotalScore),
			zap.Int("anomaly_threshold", m.AnomalyThreshold),
		)
	}

	m.allowRequest(state)
}

// ruleMatchesValue tests one extracted value against a rule: the raw value
// first, then its normalized copy when normalization changes it.
func ruleMatchesValue(rule *Rule, target, value string) bool {
	if rule.regex.MatchString(value) {
		return true
	}
	if nv, changed := normalizeForTarget(rule, target, value); changed {
		return rule.regex.MatchString(nv)
	}
	return false
}

// incrementRateLimiterBlockedRequestsMetric increments the blocked requests metric for the rate limiter.
func (m *Middleware) incrementRateLimiterBlockedRequestsMetric() {
	m.muRateLimiterMetrics.Lock()
	defer m.muRateLimiterMetrics.Unlock()
	m.rateLimiterBlockedRequests++
}

// incrementGeoIPRequestsMetric increments the geoip_blocked counter when the
// request was blocked by the country/ASN filter (it is a no-op otherwise).
func (m *Middleware) incrementGeoIPRequestsMetric(blocked bool) {
	if blocked {
		m.geoIPBlocked.Add(1)
	}
}
