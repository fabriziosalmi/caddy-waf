package caddywaf

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// The tests in this file pin a single guarantee: a value the backend receives
// is a value the rules see. Each case is a request the backend reads as an
// attack while the WAF used to inspect something else, so it was let through.
// Every request goes through Provision and ServeHTTP, so "blocked" means the
// upstream handler did not run.

// provisionWAF provisions a middleware from a rule file, the way Caddy does.
func provisionWAF(t *testing.T, rulesJSON string, configure func(m *Middleware, dir string)) *Middleware {
	t.Helper()
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.json")
	require.NoError(t, os.WriteFile(rules, []byte(rulesJSON), 0o600))
	m := &Middleware{
		RuleFiles:        []string{rules},
		LogFilePath:      filepath.Join(dir, "waf.log"),
		AnomalyThreshold: 10,
	}
	if configure != nil {
		configure(m, dir)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	require.NoError(t, m.Provision(ctx))
	t.Cleanup(func() { _ = m.Shutdown(context.Background()) })
	return m
}

// serve sends req through the WAF and reports whether the upstream ran.
func serve(t *testing.T, m *Middleware, req *http.Request) (reached bool, code int) {
	t.Helper()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached = true
		_, err := w.Write([]byte("UPSTREAM"))
		return err
	})
	w := httptest.NewRecorder()
	require.NoError(t, m.ServeHTTP(w, req, next))
	return reached, w.Code
}

// blockRule is a single blocking rule on the given targets that matches the
// shell command substitution "$(".
func blockRule(targets ...string) string {
	quoted := make([]string, len(targets))
	for i, tg := range targets {
		quoted[i] = `"` + tg + `"`
	}
	return `[{"id":"cmd-subst","phase":1,"pattern":"\\$\\(","targets":[` + strings.Join(quoted, ",") +
		`],"severity":"CRITICAL","action":"block","score":10}]`
}

func requireBlocked(t *testing.T, m *Middleware, req *http.Request) {
	t.Helper()
	reached, code := serve(t, m, req)
	assert.False(t, reached, "the upstream must not run")
	assert.Equal(t, http.StatusForbidden, code)
}

func requirePassed(t *testing.T, m *Middleware, req *http.Request) {
	t.Helper()
	reached, code := serve(t, m, req)
	assert.True(t, reached, "a benign request must reach the upstream")
	assert.Equal(t, http.StatusOK, code)
}

// TestProvisionKeepsTheWAFActiveWhenTheLogFileCannotBeOpened: Provision used to
// return right after failing to open log_path, before the rules and the IP
// blacklist were loaded, so Caddy served every request unfiltered.
func TestProvisionKeepsTheWAFActiveWhenTheLogFileCannotBeOpened(t *testing.T) {
	m := provisionWAF(t,
		`[{"id":"block-root","phase":1,"pattern":"^/$","targets":["URI"],"severity":"CRITICAL","action":"block","score":10}]`,
		func(m *Middleware, dir string) {
			m.LogFilePath = filepath.Join(dir, "no-such-dir", "waf.log")
			bl := filepath.Join(dir, "ip_blacklist.txt")
			require.NoError(t, os.WriteFile(bl, []byte("203.0.113.9\n"), 0o600))
			m.IPBlacklistFile = bl
		})

	require.NoFileExists(t, m.LogFilePath, "precondition: the log file could not be created")
	assert.Equal(t, 1, m.countLoadedRules(), "the rules must be loaded")

	requireBlocked(t, m, httptest.NewRequest(http.MethodGet, "/", nil))

	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.RemoteAddr = "203.0.113.9:40000"
	requireBlocked(t, m, req)

	requirePassed(t, m, httptest.NewRequest(http.MethodGet, "/page", nil))
}

// TestIPBlacklistChecksEveryForwardedForLine: HAProxy's option forwardfor adds
// the client as a new X-Forwarded-For line after any line the client sent. Only
// the first line used to be checked, so a forged line hid a blacklisted client.
func TestIPBlacklistChecksEveryForwardedForLine(t *testing.T) {
	m := provisionWAF(t, blockRule("URI"), func(m *Middleware, dir string) {
		bl := filepath.Join(dir, "ip_blacklist.txt")
		require.NoError(t, os.WriteFile(bl, []byte("192.0.2.10\n"), 0o600))
		m.IPBlacklistFile = bl
	})

	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.RemoteAddr = "198.51.100.1:40000"           // the proxy, not listed
	req.Header.Add("X-Forwarded-For", "8.8.8.8")    // forged by the client
	req.Header.Add("X-Forwarded-For", "192.0.2.10") // appended by the proxy
	requireBlocked(t, m, req)

	req = httptest.NewRequest(http.MethodGet, "/page", nil)
	req.RemoteAddr = "198.51.100.1:40000"
	req.Header.Add("X-Forwarded-For", "8.8.8.8")
	req.Header.Add("X-Forwarded-For", "203.0.113.50, 192.0.2.10")
	requireBlocked(t, m, req)

	req = httptest.NewRequest(http.MethodGet, "/page", nil)
	req.RemoteAddr = "198.51.100.1:40000"
	req.Header.Add("X-Forwarded-For", "8.8.8.8")
	req.Header.Add("X-Forwarded-For", "203.0.113.50")
	requirePassed(t, m, req)
}

// manyCookies returns a Cookie header with n benign cookies.
func manyCookies(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString("c")
		b.WriteString(strings.Repeat("x", i%7))
		b.WriteString("=1")
	}
	return b.String()
}

// TestCookiesTargetSeesCookiesGoRejects: COOKIES was built from r.Cookies(),
// which drops a cookie Go considers invalid. The raw header still reaches the
// backend, and lenient backends such as PHP keep the cookie.
func TestCookiesTargetSeesCookiesGoRejects(t *testing.T) {
	for _, target := range []string{"COOKIES", "REQUEST_COOKIES", "cookies"} {
		t.Run(target, func(t *testing.T) {
			m := provisionWAF(t, blockRule(target), nil)
			for _, cookie := range []string{
				`name=$(id) #"`,                    // double quote in the value: the reported case
				`name=$(id)\`,                      // backslash
				`name=$(id)` + "é",                 // non-ASCII byte
				`na(me=$(id)`,                      // a name a cookie token may not hold
				`name=%24%28id%29`,                 // percent-encoded: PHP decodes cookie values
				`a=1; name=$(id) "; b=2`,           // between valid cookies
				manyCookies(3500) + `; name=$(id)`, // past Go's cookie count limit
				`name=$(id); ` + manyCookies(3500), // first: PHP reads the first max_input_vars (1000) cookies, Go returns none
			} {
				req := httptest.NewRequest(http.MethodGet, "/page", nil)
				req.Header.Set("Cookie", cookie)
				t.Run(cookie[:min(len(cookie), 24)], func(t *testing.T) { requireBlocked(t, m, req) })
			}
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Set("Cookie", `session=abc123; theme=dark; q="quoted"`)
			requirePassed(t, m, req)
		})
	}
}

// TestNamedCookieTargetSeesEveryValueOfTheCookie: COOKIES:<name> used r.Cookie,
// the first valid cookie of that name. A duplicate, an invalid value, an
// encoded or PHP-mangled name and the documented spellings of the prefix were
// all invisible.
func TestNamedCookieTargetSeesEveryValueOfTheCookie(t *testing.T) {
	for _, tc := range []struct{ target, cookie string }{
		{"COOKIES:name", `name=ok; name=$(id)`}, // duplicate: Python's SimpleCookie reads the last
		{"COOKIES:name", `name=$(id)"`},         // invalid value Go drops
		{"COOKIES:name", `na%6De=$(id)`},        // percent-encoded name, matched after decoding (PHP 8.3 keeps cookie names as sent)
		{"COOKIES:name", `name=%24%28id%29`},    // percent-encoded value
		{"COOKIES:a_b", `a.b=$(id)`},            // PHP registers a.b as a_b
		{"COOKIES:name", `name[x]=$(id)`},       // PHP array form
		{"REQUEST_COOKIES:name", `name=$(id)`},  // documented CRS alias of the prefix
		{"cookies:name", `name=$(id)`},          // prefix is case-insensitive per docs
	} {
		t.Run(tc.target+" "+tc.cookie, func(t *testing.T) {
			m := provisionWAF(t, blockRule(tc.target), nil)
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Set("Cookie", tc.cookie)
			requireBlocked(t, m, req)

			req = httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Set("Cookie", `name=ok; a_b=ok; other=$(id)`)
			requirePassed(t, m, req)
		})
	}
}

// TestURLParamTargetSeesEveryValueOfTheParameter: URL_PARAM:<name> used
// r.URL.Query().Get, the first value Go's strict parser keeps.
func TestURLParamTargetSeesEveryValueOfTheParameter(t *testing.T) {
	for _, tc := range []struct{ target, query string }{
		{"URL_PARAM:id", "id=1&id=%24%28id%29"}, // repeated: PHP reads the last
		{"URL_PARAM:id", "id[]=%24%28id%29"},    // PHP array form
		{"URL_PARAM:id", "id=%24%28id%29;x"},    // Go drops a pair holding ";"
		{"URL_PARAM:id", "id=%24%28id%29%zz"},   // Go drops a pair with a bad escape
		{"URL_PARAM:id", "a=1;id=%24%28id%29"},  // backends that split on ";"
		{"URL_PARAM:a_b", "a.b=%24%28id%29"},    // PHP registers a.b as a_b
		{"url_param:id", "id=%24%28id%29"},      // lower-case prefix
		{"Url_Param:id", "id=%24%28id%29"},      // mixed-case prefix used to keep "Url_Param:" in the name
	} {
		t.Run(tc.target+" "+tc.query, func(t *testing.T) {
			m := provisionWAF(t, blockRule(tc.target), nil)
			requireBlocked(t, m, httptest.NewRequest(http.MethodGet, "/page?"+tc.query, nil))
			requirePassed(t, m, httptest.NewRequest(http.MethodGet, "/page?id=1&a_b=2&other=%24%28id%29", nil))
		})
	}
}

// TestNamedHeaderTargetSeesEveryLineOfTheHeader: HEADERS:<name> used
// r.Header.Get, the first line only, and matched its prefix case-sensitively.
func TestNamedHeaderTargetSeesEveryLineOfTheHeader(t *testing.T) {
	for _, tc := range []struct {
		target string
		lines  [][2]string
	}{
		{"HEADERS:X-Test", [][2]string{{"X-Test", "ok"}, {"X-Test", "$(id)"}}},
		{"HEADERS:X-Test", [][2]string{{"X_Test", "$(id)"}}}, // CGI/FastCGI reads X_Test as X-Test
		{"HEADERS:X-Test", [][2]string{{"X-Test", "ok"}, {"x_test", "$(id)"}}},
		{"headers:X-Test", [][2]string{{"X-Test", "$(id)"}}},
		{"REQUEST_HEADERS:X-Test", [][2]string{{"X-Test", "$(id)"}}},
	} {
		t.Run(tc.target, func(t *testing.T) {
			m := provisionWAF(t, blockRule(tc.target), nil)
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			for _, l := range tc.lines {
				// Direct map access keeps a non-canonical name such as X_Test,
				// as Go's server does for a name it cannot canonicalise.
				req.Header[l[0]] = append(req.Header[l[0]], l[1])
			}
			requireBlocked(t, m, req)

			req = httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Add("X-Test", "ok")
			req.Header.Add("X-Test", "fine")
			req.Header.Set("X-Other", "$(id)")
			requirePassed(t, m, req)
		})
	}
}

// TestAliasTargetsGetTheDefaultDecodingOfTheirTarget: the default decoding chain
// was keyed on the spelling, so QUERY_STRING and REQUEST_COOKIES got none while
// ARGS and COOKIES got it.
func TestAliasTargetsGetTheDefaultDecodingOfTheirTarget(t *testing.T) {
	m := provisionWAF(t, blockRule("QUERY_STRING"), nil)
	requireBlocked(t, m, httptest.NewRequest(http.MethodGet, "/page?q=%24%28id%29", nil))

	m = provisionWAF(t, blockRule("REQUEST_COOKIES"), nil)
	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	req.Header.Set("Cookie", "name=%24%28id%29")
	requireBlocked(t, m, req)
}

// TestExtractValuesKeepsThePrimaryValueAndAddsTheRest: the primary value is the
// one each target has always produced, so no rule that matched before stops
// matching, and the common single-value case carries no extra values.
func TestExtractValuesKeepsThePrimaryValueAndAddsTheRest(t *testing.T) {
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)

	req := httptest.NewRequest(http.MethodGet, "/page?id=1&id=2", nil)
	req.Header.Add("X-Test", "first")
	req.Header.Add("X-Test", "second")
	req.Header.Set("Cookie", `a=1; bad=x"y; a=2; b="q"; c=\z`)

	primary, extra, err := rve.ExtractValues("URL_PARAM:id", req, nil)
	require.NoError(t, err)
	assert.Equal(t, "1", primary)
	assert.Equal(t, []string{"2"}, extra)

	primary, extra, err = rve.ExtractValues("HEADERS:X-Test", req, nil)
	require.NoError(t, err)
	assert.Equal(t, "first", primary)
	assert.Equal(t, []string{"second", "first, second"}, extra)

	primary, extra, err = rve.ExtractValues("COOKIES", req, nil)
	require.NoError(t, err)
	assert.Equal(t, "a=1", primary, "the first cookie Go returns")
	assert.Equal(t, []string{"a=2", "b=q", `bad=x"y`, `c=\z`}, extra,
		"every other cookie Go returns, then each cookie Go dropped, alone and as sent")

	w := httptest.NewRecorder()
	w.Header().Add("X-Resp", "one")
	w.Header().Add("X-Resp", "two")
	primary, extra, err = rve.ExtractValues("RESPONSE_HEADERS:X-Resp", req, w)
	require.NoError(t, err)
	assert.Equal(t, "one", primary)
	assert.Equal(t, []string{"two"}, extra)

	plain := httptest.NewRequest(http.MethodGet, "/page?id=1", nil)
	plain.Header.Set("User-Agent", "Mozilla/5.0")
	plain.Header.Set("Cookie", `session=abc; theme=dark; q="quoted"`)
	for _, target := range []string{"URL_PARAM:id", "HEADERS:User-Agent", "COOKIES:session", "ARGS", "HEADERS"} {
		_, extra, err := rve.ExtractValues(target, plain, nil)
		require.NoError(t, err, target)
		assert.Nil(t, extra, "%s: a single-value request has no extra values", target)
	}
}

// TestEveryValueIsTestedAlone: with ten thousand values of a parameter, cookie
// or header, the last one (the one PHP reads) is still tested on its own, so an
// anchored pattern matches it; joining the values past a bound let ^...$ miss
// it. Identical repeats collapse into one value, and the values never hold
// much more than the request does.
func TestEveryValueIsTestedAlone(t *testing.T) {
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	const n = 10000
	var q, c strings.Builder
	req := httptest.NewRequest(http.MethodGet, "/page", nil)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&q, "id=v%d&", i)
		fmt.Fprintf(&c, "x(%d=1; ", i) // invalid name: Go drops every one
		req.Header.Add("X-Test", fmt.Sprintf("v%d", i))
	}
	q.WriteString("id=%24%28id%29")
	c.WriteString("name=$(id)")
	req.URL.RawQuery = q.String()
	req.Header.Set("Cookie", c.String())
	req.Header.Add("X-Test", "$(id)")

	sources := map[string]int{
		"URL_PARAM:id":   len(req.URL.RawQuery),
		"COOKIES":        c.Len(),
		"HEADERS:X-Test": len(strings.Join(req.Header.Values("X-Test"), ", ")),
	}
	for target, size := range sources {
		primary, extra, err := rve.ExtractValues(target, req, nil)
		require.NoError(t, err, target)
		total := len(primary)
		for _, v := range extra {
			total += len(v)
		}
		assert.LessOrEqual(t, total, 2*size+64, "%s: the values must not outgrow the request", target)
		assert.Contains(t, extra, map[string]string{
			"URL_PARAM:id": "$(id)", "COOKIES": "name=$(id)", "HEADERS:X-Test": "$(id)",
		}[target], "%s: the last value must be a value of its own", target)
	}

	for target := range sources {
		rule := `[{"id":"anchored","phase":1,"pattern":"^(name=)?\\$\\(id\\)$","targets":["` + target +
			`"],"severity":"CRITICAL","action":"block","score":10}]`
		requireBlocked(t, provisionWAF(t, rule, nil), req)
	}

	same := httptest.NewRequest(http.MethodGet, "/page?"+strings.Repeat("id=v&", n)+"id=v", nil)
	primary, extra, err := rve.ExtractValues("URL_PARAM:id", same, nil)
	require.NoError(t, err)
	assert.Equal(t, "v", primary)
	assert.Empty(t, extra, "identical repeats are one value")
}

// TestBundledRulesDoNotBlockOrdinaryCookies runs the documented CRS setup
// (rules.json, crs-pl1.json, anomaly_threshold 5, log_scores_block) on ordinary
// cookies. A quoted cookie value is legal, and two of them must not let the ";"
// between them complete a CRS pattern (942540) the way one serialised string
// did. Segment's analytics.js stores its ids with percent-encoded quotes, which
// Go keeps and the CRS decodes: joined, the two ajs_ cookies read
// "user-42"; ajs_anonymous_id= and were blocked. A quote and a ";" inside one
// cookie are still blocked.
func TestBundledRulesDoNotBlockOrdinaryCookies(t *testing.T) {
	rulesJSON, err := os.ReadFile("rules.json")
	require.NoError(t, err)
	m := provisionWAF(t, string(rulesJSON), func(m *Middleware, dir string) {
		m.RuleFiles = append(m.RuleFiles, filepath.Join("rules", "crs", "crs-pl1.json"))
		m.AnomalyThreshold = 5
		m.LogScoresBlock = true
	})
	for _, cookie := range []string{
		`pref="a b"; session=abc123`,
		`a="x"; b="y"; c=1`,
		`session=abc123; theme=dark`,
		`ajs_user_id=%22user-42%22; ajs_anonymous_id=%22a1b2c3d4-e5f6-7890-abcd-ef1234567890%22`,
	} {
		t.Run(cookie, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Set("Cookie", cookie)
			requirePassed(t, m, req)
		})
	}
	for _, cookie := range []string{
		`user=admin%27%3B`,
		`theme=dark; user=admin%27%3B; session=abc123`,
	} {
		t.Run("blocked "+cookie, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			req.Header.Set("Cookie", cookie)
			requireBlocked(t, m, req)
		})
	}
}

// multipartBody builds a multipart/form-data body by hand, so a test can send
// Content-Disposition headers exactly as a client would, malformed ones
// included.
func multipartBody(parts ...[2]string) (string, string) {
	const boundary = "XyZBoundary42"
	var b strings.Builder
	for _, p := range parts {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString(p[0] + "\r\n\r\n")
		b.WriteString(p[1] + "\r\n")
	}
	b.WriteString("--" + boundary + "--\r\n")
	return b.String(), "multipart/form-data; boundary=" + boundary
}

// TestUploadedFileTargetsSeeTheUpload: nothing called ParseMultipartForm, so
// FILE_NAME and FILE_MIME_TYPE were always empty and every upload rule was
// inert. The parts are now read from the buffered body.
func TestUploadedFileTargetsSeeTheUpload(t *testing.T) {
	php := `[{"id":"php-upload","phase":2,"pattern":"(?i)\\.php$","targets":["FILE_NAME"],"severity":"CRITICAL","action":"block","score":10},
	         {"id":"traversal","phase":2,"pattern":"\\.\\./","targets":["FILE_NAME"],"severity":"CRITICAL","action":"block","score":10},
	         {"id":"php-mime","phase":2,"pattern":"(?i)x-httpd-php","targets":["FILE_MIME_TYPE"],"severity":"CRITICAL","action":"block","score":10}]`
	m := provisionWAF(t, php, nil)
	post := func(parts ...[2]string) *http.Request {
		body, ct := multipartBody(parts...)
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		req.Header.Set("Content-Type", ct)
		return req
	}
	text := "Content-Type: text/plain"
	for name, req := range map[string]*http.Request{
		"php file":            post([2]string{`Content-Disposition: form-data; name="f"; filename="shell.php"` + "\r\n" + text, "x"}),
		"second file":         post([2]string{`Content-Disposition: form-data; name="a"; filename="ok.txt"` + "\r\n" + text, "x"}, [2]string{`Content-Disposition: form-data; name="b"; filename="shell.php"` + "\r\n" + text, "x"}),
		"traversal kept":      post([2]string{`Content-Disposition: form-data; name="f"; filename="../../var/www/x.txt"` + "\r\n" + text, "x"}),
		"two filename params": post([2]string{`Content-Disposition: form-data; name="f"; filename="ok.txt"; filename="shell.php"` + "\r\n" + text, "x"}),
		"filename star":       post([2]string{`Content-Disposition: form-data; name="f"; filename*=UTF-8''shell.php` + "\r\n" + text, "x"}),
		"unquoted":            post([2]string{`Content-Disposition: form-data; name=f; filename=shell.php` + "\r\n" + text, "x"}),
		"php mime":            post([2]string{`Content-Disposition: form-data; name="f"; filename="a.txt"` + "\r\nContent-Type: application/x-httpd-php", "x"}),
	} {
		t.Run(name, func(t *testing.T) { requireBlocked(t, m, req) })
	}
	requirePassed(t, m, post(
		[2]string{`Content-Disposition: form-data; name="title"`, "holiday"},
		[2]string{`Content-Disposition: form-data; name="photo"; filename="beach.jpg"` + "\r\nContent-Type: image/jpeg", "\xff\xd8\xff"},
	))
	plain := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(`filename="shell.php"`))
	plain.Header.Set("Content-Type", "text/plain")
	requirePassed(t, m, plain)
}

// TestUploadsWithAContentTypeGoRejects: Go's mime.ParseMediaType rejects a
// Content-Type with two boundary parameters, a parameter without "=", or a
// boundary holding "," or "@", so no file name was read, while PHP 8.3 takes
// the first "boundary" in the header (even inside another parameter name),
// ends it at "," or ";", and stored shell.php. PHP also removes single quotes
// around a filename. Reported by Adam Palmer; each case was checked against
// PHP 8.3.38.
func TestUploadsWithAContentTypeGoRejects(t *testing.T) {
	m := provisionWAF(t, `[{"id":"php-upload","phase":2,"pattern":"(?i)\\.php$","targets":["FILE_NAME"],"severity":"CRITICAL","action":"block","score":10}]`, nil)
	post := func(contentType, boundary, disposition string) *http.Request {
		body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"f\"; " + disposition +
			"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--" + boundary + "--\r\n"
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		return req
	}
	php := `filename="shell.php"`
	for name, req := range map[string]*http.Request{
		"two boundaries":          post("multipart/form-data; boundary=XbX; boundary=Zz", "XbX", php),
		"parameter without =":     post("multipart/form-data; boundary=XbX; a", "XbX", php),
		"comma ends the boundary": post("multipart/form-data; boundary=XbX,foo", "XbX", php),
		"at sign":                 post("multipart/form-data; boundary=X@X", "X@X", php),
		"single quotes":           post("multipart/form-data; boundary=XbX", "XbX", `filename='shell.php'`),
		"boundary inside a name":  post("multipart/form-data; xboundary=AAA; boundary=XbX", "AAA", php),
		"space after =":           post("multipart/form-data; boundary= XbX", " XbX", php),
		"uppercase":               post("multipart/form-data; BOUNDARY=XbX", "XbX", php),
	} {
		t.Run(name, func(t *testing.T) { requireBlocked(t, m, req) })
	}
	// Bytes that are not UTF-8, or that lowercase to a longer sequence, before
	// the parameter shifted the position found in a lowercased copy: the name
	// was missed, and with more such bytes the slice went out of range.
	ff := strings.Repeat("\xff", 20)
	for name, req := range map[string]*http.Request{
		"invalid UTF-8 before filename":    post("multipart/form-data; boundary=XbX", "XbX", ff+` filename="shell.php"`),
		"dotted capital I before filename": post("multipart/form-data; boundary=XbX", "XbX", strings.Repeat("İ", 20)+` filename="shell.php"`),
		"invalid UTF-8 before boundary":    post("multipart/form-data; "+ff+" boundary=X@X", "X@X", php),
	} {
		t.Run(name, func(t *testing.T) { requireBlocked(t, m, req) })
	}
	requirePassed(t, m, post("multipart/form-data; boundary=XbX; boundary=Zz", "XbX", `filename="photo.jpg"`))
	requirePassed(t, m, post("multipart/form-data; boundary=X@X", "X@X", `filename='notes.txt'`))
}

// TestUploadsReadTheWayPHPReadsThem: each body below makes PHP 8.3 store a
// file whose name ends in .php (checked on php:8.3-cli-alpine), while Go's
// parser rejects the header or the body, or reads another name.
func TestUploadsReadTheWayPHPReadsThem(t *testing.T) {
	m := provisionWAF(t, `[{"id":"php-upload","phase":2,"pattern":"(?i)\\.php$","targets":["FILE_NAME"],"severity":"CRITICAL","action":"block","score":10}]`, nil)
	req := func(contentType, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		return r
	}
	part := func(disposition string) string {
		return "--XbX\r\nContent-Disposition: form-data; name=\"f\"; " + disposition +
			"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XbX--\r\n"
	}
	ct := "multipart/form-data; boundary=XbX"
	php := `filename="shell.php"`
	for name, r := range map[string]*http.Request{
		"comma after the media type":       req("multipart/form-data, boundary=XbX", part(php)),
		"space after the media type":       req("multipart/form-data boundary=XbX", part(php)),
		"comma and a token before ;":       req("multipart/form-data,x; boundary=XbX", part(php)),
		"escaped quote in a quoted name":   req(ct, part(`filename='a\'.php'`)),
		"unquoted name ends at a space":    req(ct, part(`filename=shell.php junk`)),
		"quoted ; inside an unquoted name": req(ct, part(`filename=a"b;x".php`)),
		"vertical tab before the name":     req(ct, part("filename=\v\"shell.php\"")),
		"form feed before the name":        req(ct, part("filename=\f\"shell.php\"")),
		"header continued on a line without a colon": req(ct,
			"--XbX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell\r\n.php\"\r\n\r\nhello\r\n--XbX--\r\n"),
		"malformed line in an earlier part": req(ct,
			"--XbX\r\nContent-Disposition: form-data; name=\"a\"\r\njunk\r\n\r\nv\r\n"+
				"--XbX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhello\r\n--XbX--\r\n"),
		"header inside a line longer than PHP's buffer": req(ct,
			"--XbX\r\nX-Pad: "+strings.Repeat("A", phpFillUnit-7)+
				"Content-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhello\r\n--XbX--\r\n"),
		"continuation that fills PHP's buffer": req(ct,
			"--XbX\nContent-Disposition: form-data; name=\"f\"; filename=x\n"+strings.Repeat("B", phpFillUnit-4)+".php\nzzz\n\nhello\n--XbX--\n"),
	} {
		t.Run(name, func(t *testing.T) { requireBlocked(t, m, r) })
	}
	requirePassed(t, m, req("multipart/form-data, boundary=XbX", part(`filename="photo.jpg"`)))
	// Header text inside the data of a file is not a part.
	requirePassed(t, m, req(ct, "--XbX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"notes.txt\"\r\n\r\n"+
		"Content-Disposition: form-data; name=\"g\"; filename=\"evil.php\"\r\n\r\n--XbX--\r\n"))
}

// TestPHPDispositionFileNames pins the reading of rfc1867.c on single values.
func TestPHPDispositionFileNames(t *testing.T) {
	for cd, want := range map[string][]string{
		`form-data; name="f"; filename="a.txt"`:     {"a.txt", "a.txt"},
		`form-data; filename='a\'.php'`:             {"a'.php", "a'.php"},
		`form-data; filename="a\\b.php"`:            {`a\b.php`, "b.php"},
		`form-data; filename="dir/x.php"`:           {"dir/x.php", "x.php"},
		`form-data; filename=x.php y`:               {"x.php", "x.php"},
		`form-data; name="a;filename=b.txt"`:        nil,
		`form-data; FILENAME="u.php"`:               {"u.php", "u.php"},
		`form-data; filename=="q.php"`:              {"q.php", "q.php"},
		`form-data; filename ="sp.php"`:             nil,
		`form-data; filename="a.txt"; filename="b"`: {"a.txt", "a.txt", "b", "b"},
	} {
		assert.Equal(t, want, phpDispositionFileNames(cd), cd)
	}
}

// TestQuotedCookieValueKeepsItsSemicolon: Python's http.cookies reads a="x;id"
// as the cookie a with the value x;id, so a pattern that needs the ";" must see
// the pair whole, not only the halves a split on ";" yields.
func TestQuotedCookieValueKeepsItsSemicolon(t *testing.T) {
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", `a="x;id"; b=1; c="p\";q"`)

	_, extra, err := rve.ExtractValues("COOKIES", req, nil)
	require.NoError(t, err)
	assert.Contains(t, extra, `a="x;id"`)
	assert.Contains(t, extra, `c="p\";q"`, "a backslash escapes the quote inside a quoted value")

	primary, extra, err := rve.ExtractValues("COOKIES:a", req, nil)
	require.NoError(t, err)
	assert.Contains(t, append([]string{primary}, extra...), "x;id")

	rule := `[{"id":"semi","phase":1,"pattern":";id\\b","targets":["COOKIES:a"],"severity":"CRITICAL","action":"block","score":10}]`
	requireBlocked(t, provisionWAF(t, rule, nil), req)
	rule = `[{"id":"semi","phase":1,"pattern":";id\\b","targets":["COOKIES"],"severity":"CRITICAL","action":"block","score":10}]`
	requireBlocked(t, provisionWAF(t, rule, nil), req)
}

// TestCookiesGoAcceptsAreNotExtraValues: Go keeps "a= b" as the cookie a with
// the value " b". Trimming the raw value lost the match, so every later cookie,
// valid or not, became an extra value.
func TestCookiesGoAcceptsAreNotExtraValues(t *testing.T) {
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", `a= b; c=1; d=" e"`)
	primary, extra, err := rve.ExtractValues("COOKIES", req, nil)
	require.NoError(t, err)
	assert.Equal(t, "a= b", primary)
	assert.Equal(t, []string{"c=1", "d= e"}, extra, "every pair was parsed by Go, and none is repeated as sent")
}

// TestUserAgentAndContentTypeSeeEveryLine: USER_AGENT and CONTENT_TYPE read
// only the first header line, while a FastCGI backend gets the lines joined.
func TestUserAgentAndContentTypeSeeEveryLine(t *testing.T) {
	for _, tc := range []struct{ target, header string }{
		{"USER_AGENT", "User-Agent"},
		{"CONTENT_TYPE", "Content-Type"},
	} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Add(tc.header, "benign/1.0")
		req.Header.Add(tc.header, "$(id)")
		requireBlocked(t, provisionWAF(t, blockRule(tc.target), nil), req)

		ok := httptest.NewRequest(http.MethodGet, "/", nil)
		ok.Header.Add(tc.header, "benign/1.0")
		requirePassed(t, provisionWAF(t, blockRule(tc.target), nil), ok)
	}

	// An absent User-Agent is still the empty value, not a skipped target.
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Del("User-Agent")
	v, extra, err := rve.ExtractValues("USER_AGENT", req, nil)
	assert.NoError(t, err)
	assert.Empty(t, v)
	assert.Empty(t, extra)
}

// TestNamedTargetsMatchNamesInAnyCase: ASP.NET Core looks up query keys and
// cookie names ignoring case, so Request.Query["id"] also returns "ID=" and
// "Id=". A rule on URL_PARAM:id or COOKIES:session missed those spellings.
func TestNamedTargetsMatchNamesInAnyCase(t *testing.T) {
	param := provisionWAF(t, blockRule("URL_PARAM:id"), nil)
	for _, q := range []string{"ID=%24%28id%29", "Id=%24%28id%29", "a=1&iD=%24%28id%29"} {
		requireBlocked(t, param, httptest.NewRequest(http.MethodGet, "/page?"+q, nil))
	}
	requirePassed(t, param, httptest.NewRequest(http.MethodGet, "/page?ID=42&id=7", nil))

	cookie := provisionWAF(t, blockRule("COOKIES:session"), nil)
	for _, c := range []string{"SESSION=$(id)", "theme=dark; Session=$(id)"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", c)
		requireBlocked(t, cookie, req)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", "SESSION=abc123")
	requirePassed(t, cookie, req)
}
