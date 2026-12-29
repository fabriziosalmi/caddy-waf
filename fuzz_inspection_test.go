package caddywaf

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// fuzzMarker is what the fuzzers plant in a cookie or parameter value; the
// property is that the WAF sees it wherever a backend would.
const fuzzMarker = "ZQXMARK"

func allValues(primary string, extra []string) string {
	return primary + "\x00" + strings.Join(extra, "\x00")
}

// valuesSize is the total length of the values of a target.
func valuesSize(primary string, extra []string) int {
	n := len(primary)
	for _, v := range extra {
		n += len(v)
	}
	return n
}

// FuzzCookieInspection: whatever the Cookie header holds, a pair that carries
// the marker in its value is inspected by COOKIES and COOKIES:zz, the values
// stay within three times the header (the parsed cookies, the raw pairs and the
// quote-aware pairs), and nothing panics.
func FuzzCookieInspection(f *testing.F) {
	for _, seed := range []string{
		`a=1; b=2`, `name=x"; b=2`, `a="q"; b=\z`, `x(=1; y=é`, `;;; =; a`, `a=1;b=2;;c`,
		`a=%22; b=%zz`, `a=1, b=2`, "a=1;\tb=2", `n=v1; n=v2; n=v3`,
	} {
		f.Add(seed, 1, `"`)
		f.Add(seed, 0, `\\`)
		f.Add(seed, 2, "é")
	}
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	f.Fuzz(func(t *testing.T, header string, pos int, suffix string) {
		if strings.ContainsAny(header+suffix, "\r\n\x00") || strings.ContainsRune(suffix, ';') || len(header) > 4096 {
			t.Skip() // not a header value a server would deliver
		}
		pairs := strings.Split(header, ";")
		if pos < 0 {
			pos = -pos
		}
		i := pos % (len(pairs) + 1)
		// The suffix after the marker often makes the pair invalid for Go (a
		// quote, a backslash, a non-ASCII byte), which is the case that matters.
		planted := "zz=" + fuzzMarker + suffix
		pairs = append(pairs[:i], append([]string{planted}, pairs[i:]...)...)
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", strings.Join(pairs, ";"))

		primary, extra, err := rve.ExtractValues("COOKIES", req, nil)
		if err != nil {
			t.Fatalf("COOKIES not extracted from %q: %v", req.Header.Get("Cookie"), err)
		}
		if size := valuesSize(primary, extra); size > 3*len(req.Header.Get("Cookie"))+64 {
			t.Fatalf("values hold %d bytes for a %d-byte header", size, len(req.Header.Get("Cookie")))
		}
		if !strings.Contains(allValues(primary, extra), fuzzMarker) {
			t.Fatalf("marker not inspected in %q: primary=%q extra=%q", req.Header.Get("Cookie"), primary, extra)
		}
		v, x, err := rve.ExtractValues("COOKIES:zz", req, nil)
		if err != nil || !strings.Contains(allValues(v, x), fuzzMarker) {
			t.Fatalf("COOKIES:zz missed the marker in %q: %q %q %v", req.Header.Get("Cookie"), v, x, err)
		}
	})
}

// FuzzURLParamInspection: whatever the query holds, a pair named "id" (after
// percent-decoding) whose value carries the marker is inspected by
// URL_PARAM:id, decoded, the values stay within three times the query, and
// nothing panics.
func FuzzURLParamInspection(f *testing.F) {
	for _, seed := range []string{
		`a=1&b=2`, `id=1&id=2`, `a=%zz&b=;`, `id[]=1`, `a.b=1&a b=2`, `&&=&`, `a=1;b=2`, `%69d=1`, `id=%`,
	} {
		f.Add(seed, 0, false, ";")
		f.Add(seed, 1, true, "%zz")
	}
	rve := NewRequestValueExtractor(zap.NewNop(), false, 0)
	f.Fuzz(func(t *testing.T, query string, pos int, encodeName bool, suffix string) {
		if strings.ContainsAny(query+suffix, " #\x00\r\n") || strings.ContainsRune(suffix, '&') || len(query) > 4096 {
			t.Skip()
		}
		pairs := strings.Split(query, "&")
		if pos < 0 {
			pos = -pos
		}
		i := pos % (len(pairs) + 1)
		name := "id"
		if encodeName {
			name = "%69d"
		}
		// The raw suffix often makes the pair invalid for Go (";", a bad escape).
		planted := name + "=" + url.QueryEscape(fuzzMarker+`$(";`) + suffix
		pairs = append(pairs[:i], append([]string{planted}, pairs[i:]...)...)
		u := &url.URL{Path: "/", RawQuery: strings.Join(pairs, "&")}

		primary, extra, err := rve.extractURLParam(u, "id", "URL_PARAM:id")
		if err != nil {
			t.Fatalf("URL_PARAM:id not extracted from %q: %v", u.RawQuery, err)
		}
		if size := valuesSize(primary, extra); size > 3*len(u.RawQuery)+64 {
			t.Fatalf("values hold %d bytes for a %d-byte query", size, len(u.RawQuery))
		}
		if !strings.Contains(allValues(primary, extra), fuzzMarker+`$(";`) {
			t.Fatalf("decoded marker not inspected in %q: primary=%q extra=%q", u.RawQuery, primary, extra)
		}
	})
}

// FuzzUploadNames: whatever bytes come before them, a filename= parameter of
// a part and a boundary= parameter of the Content-Type are found, and no input
// panics. The prefix is kept free of the bytes and words that would change
// what the parameter means.
func FuzzUploadNames(f *testing.F) {
	f.Add([]byte("form-data; name=x"))
	f.Add([]byte("\xff\xfe\xfd"))
	f.Add([]byte("İİİİ"))
	f.Fuzz(func(t *testing.T, prefix []byte) {
		p := string(prefix)
		dispositionFileNames(p)
		multipartBoundaries("multipart/form-data; " + p)
		lower := strings.ToLower(p)
		if strings.ContainsAny(p, "=;,\"'\r\n") || strings.Contains(lower, "filename") || strings.Contains(lower, "boundary") {
			return
		}
		names, isFile := dispositionFileNames(p + ` filename="shell.php"`)
		if !isFile || !slices.Contains(names, "shell.php") {
			t.Fatalf("prefix %q: file names %q", p, names)
		}
		if b := multipartBoundaries("multipart/form-data; " + p + " boundary=XbX"); !slices.Contains(b, "XbX") {
			t.Fatalf("prefix %q: boundaries %q", p, b)
		}
	})
}

// FuzzPHPUploads: whatever lines come before it, a part that names shell.php
// is found by the PHP reading of the body, and no body panics. If the lines
// before leave PHP inside the headers of an earlier part, the boundary line is
// one more header line there and the Content-Disposition after it is still a
// header of that part.
func FuzzPHPUploads(f *testing.F) {
	f.Add([]byte(""), []byte(`form-data; name="a"`))
	f.Add([]byte("--XbX\r\nContent-Disposition: form-data; name=\"a\"\r\njunk"), []byte(`form-data; filename='x\'`))
	f.Add([]byte("--XbX\r\n"+strings.Repeat("A", phpFillUnit+3)), []byte("form-data; filename=\v\"y\""))
	f.Fuzz(func(t *testing.T, prefix, disposition []byte) {
		phpUploads(append(slices.Clone(prefix), disposition...), "XbX")
		phpDispositionFileNames(string(disposition))
		part := "--XbX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"shell.php\"\r\n\r\nhello\r\n--XbX--\r\n"
		body := append(slices.Clone(prefix), "\n"+part...)
		if names, _ := phpUploads(body, "XbX"); !slices.Contains(names, "shell.php") {
			t.Fatalf("prefix %q: file names %q", prefix, names)
		}
		d := string(disposition)
		if strings.ContainsAny(d, `"'`) {
			return
		}
		if names := phpDispositionFileNames(d + `; filename="shell.php"`); !slices.Contains(names, "shell.php") {
			t.Fatalf("disposition %q: file names %q", d, names)
		}
	})
}
