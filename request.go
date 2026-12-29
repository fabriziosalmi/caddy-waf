package caddywaf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"go.uber.org/zap"
)

// Sentinel extraction errors for the common "target is simply absent or not
// applicable in this phase" cases. They are returned as-is instead of a fresh
// fmt.Errorf so the benign hot path does not allocate and format an error for
// every missing target on every request (#238). The call sites already log the
// target name at debug, and no caller branches on the message -- only on
// err != nil -- so no information is lost.
var (
	errExtractTargetAbsent  = errors.New("extraction target not present")
	errExtractTargetNotHere = errors.New("extraction target not accessible in this phase")
	errExtractValueEmpty    = errors.New("extraction target value is empty")
)

// RequestValueExtractor struct
type RequestValueExtractor struct {
	logger              *zap.Logger
	redactSensitiveData bool // Add this field
	maxBodySize         int64
}

// Extraction Target Constants - Improved Readability and Maintainability
const (
	TargetMethod                = "METHOD"
	TargetRemoteIP              = "REMOTE_IP"
	TargetProtocol              = "PROTOCOL"
	TargetHost                  = "HOST"
	TargetArgs                  = "ARGS"
	TargetUserAgent             = "USER_AGENT"
	TargetPath                  = "PATH"
	TargetURI                   = "URI"
	TargetBody                  = "BODY"
	TargetHeaders               = "HEADERS"          // Full request headers
	TargetResponseHeaders       = "RESPONSE_HEADERS" // Full response headers
	TargetResponseBody          = "RESPONSE_BODY"    // Full response body
	TargetFileName              = "FILE_NAME"
	TargetFileMIMEType          = "FILE_MIME_TYPE"
	TargetCookies               = "COOKIES" // All cookies
	TargetURLParamPrefix        = "URL_PARAM:"
	TargetJSONPathPrefix        = "JSON_PATH:"
	TargetContentType           = "CONTENT_TYPE"
	TargetURL                   = "URL"
	TargetCookiesPrefix         = "COOKIES:"          // Dynamic cookie extraction prefix
	TargetHeadersPrefix         = "HEADERS:"          // Dynamic header extraction prefix
	TargetResponseHeadersPrefix = "RESPONSE_HEADERS:" // Dynamic response header extraction prefix
)

var targetAliases = map[string]string{
	"REQUEST_HEADERS":  "HEADERS",
	"REQUEST_COOKIES":  "COOKIES",
	"REQUEST_URI":      "URI",
	"REQUEST_URI_RAW":  "URI",
	"QUERY_STRING":     "ARGS",
	"REQUEST_BODY":     "BODY",
	"REQUEST_FILENAME": "PATH",
	"REQUEST_METHOD":   "METHOD",
	"REMOTE_ADDR":      "REMOTE_IP",
}

var sensitiveTargets = []string{"password", "token", "apikey", "authorization", "secret"} // Define sensitive targets for redaction as package variable

// NewRequestValueExtractor creates a new RequestValueExtractor with a given logger
func NewRequestValueExtractor(logger *zap.Logger, redactSensitiveData bool, maxBodySize int64) *RequestValueExtractor {
	if maxBodySize <= 0 {
		maxBodySize = 10 * 1024 * 1024 // Default 10MB
	}
	return &RequestValueExtractor{logger: logger, redactSensitiveData: redactSensitiveData, maxBodySize: maxBodySize}
}

// targetPrefixAliases are the ModSecurity/CRS spellings of the dynamic target
// prefixes, matched case-insensitively like the canonical prefixes.
var targetPrefixAliases = [...]struct{ alias, canon string }{
	{"REQUEST_HEADERS:", TargetHeadersPrefix},
	{"REQUEST_COOKIES:", TargetCookiesPrefix},
}

// hasPrefixFoldASCII reports whether s starts with the ASCII prefix, ignoring
// ASCII case. It compares bytes, so a non-ASCII letter that upper-cases to an
// ASCII one (U+017F upper-cases to "S") can never shift the argument that
// follows the prefix.
func hasPrefixFoldASCII(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c != prefix[i] {
			return false
		}
	}
	return true
}

// dynamicTargetPrefixes are the canonical dynamic target prefixes.
var dynamicTargetPrefixes = [...]string{
	TargetHeadersPrefix, TargetResponseHeadersPrefix, TargetCookiesPrefix,
	TargetURLParamPrefix, TargetJSONPathPrefix,
}

// dynamicTarget splits a dynamic target into its canonical prefix and its
// argument. The prefix, or its ModSecurity/CRS alias, is matched ignoring ASCII
// case; the argument keeps its case. prefix is "" when target is not dynamic.
func dynamicTarget(target string) (prefix, arg string) {
	for _, a := range targetPrefixAliases {
		if hasPrefixFoldASCII(target, a.alias) {
			return a.canon, target[len(a.alias):]
		}
	}
	for _, p := range dynamicTargetPrefixes {
		if hasPrefixFoldASCII(target, p) {
			return p, target[len(p):]
		}
	}
	return "", ""
}

// ExtractValue extracts the primary value of a target, handling comma separated
// targets. It is the value the rule engine always tests first; ExtractValues
// adds the further values of the same target.
func (rve *RequestValueExtractor) ExtractValue(target string, r *http.Request, w http.ResponseWriter) (string, error) {
	v, _, err := rve.ExtractValues(target, r, w)
	return v, err
}

// ExtractValues returns the primary value of a target and, for targets that can
// carry more than one value, the others: every line of a repeated header, every
// value of a repeated parameter or cookie, and the cookies as sent when Go's
// cookie parser dropped or changed some of them. The primary value is what this
// target has always produced, so a rule that matches it keeps matching; the
// extra values only add coverage. extra is nil for the common single-value case,
// so that case does not allocate.
func (rve *RequestValueExtractor) ExtractValues(target string, r *http.Request, w http.ResponseWriter) (primary string, extra []string, err error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", nil, fmt.Errorf("empty extraction target")
	}
	// If target is a comma separated list, extract values and return them separated by commas.
	if strings.Contains(target, ",") {
		var values []string
		targets := strings.Split(target, ",")
		for _, t := range targets {
			t = strings.TrimSpace(t)
			v, more, err := rve.extractSingleValue(t, r, w)
			if err == nil {
				values = append(values, v)
				extra = append(extra, more...)
			} else {
				rve.logger.Debug("Failed to extract single value from multiple targets.", zap.String("target", t), zap.Error(err))
				// if one extraction fails we continue and don't return an error.
			}
		}
		return strings.Join(values, ","), extra, nil // Returning concatenated values
	}
	return rve.extractSingleValue(target, r, w)
}

// extractSingleValue extracts the values of a single target
func (rve *RequestValueExtractor) extractSingleValue(target string, r *http.Request, w http.ResponseWriter) (string, []string, error) {
	target = strings.TrimSpace(target)
	targetUpper := strings.ToUpper(target)
	// Canonicalise ModSecurity/CRS target aliases so SecLang-derived rule files
	// resolve. Without this, targets like REQUEST_COOKIES fell through to
	// "unknown extraction target" and were silently skipped -- 135 bundled rules
	// lost cookie/header coverage and one was fully inert.
	if canon, ok := targetAliases[targetUpper]; ok {
		targetUpper = canon
	}
	var unredactedValue string
	var extra []string
	var err error

	// Static dispatch on the (canonicalised, upper-cased) target. This runs once
	// per rule-target on the hot path, so it must not allocate: a previous
	// implementation built a 16-entry map of closures on every call, which was
	// the single largest source of per-request allocations (#115).
	switch targetUpper {
	case TargetMethod:
		unredactedValue = r.Method
	case TargetRemoteIP:
		// Resolved under the trusted_proxies boundary in ServeHTTP; falls back
		// to the raw peer address when not set (e.g. a direct extractor call).
		if v, ok := r.Context().Value(clientIPKey{}).(string); ok && v != "" {
			unredactedValue = v
		} else {
			unredactedValue = extractIP(r.RemoteAddr) // bare IP, consistent with the resolved value
		}
	case TargetProtocol:
		unredactedValue = r.Proto
	case TargetHost:
		unredactedValue = r.Host
	case TargetArgs:
		unredactedValue = r.URL.RawQuery
		err = rve.checkEmpty(unredactedValue, target, "Query string is empty")
	case TargetUserAgent:
		// Every line, as HEADERS:User-Agent; an absent header is still the
		// empty value, as before.
		unredactedValue, extra, _ = rve.extractDynamicHeader(r.Header, "User-Agent", target)
		rve.logIfEmpty(unredactedValue, target, "User-Agent is empty")
	case TargetPath:
		unredactedValue = r.URL.Path
		rve.logIfEmpty(unredactedValue, target, "Request path is empty")
	case TargetURI:
		unredactedValue = r.URL.RequestURI()
		rve.logIfEmpty(unredactedValue, target, "Request URI is empty")
	case TargetBody:
		unredactedValue, err = rve.extractBody(r, target)
	case TargetHeaders:
		unredactedValue, err = rve.extractAllHeaders(r.Header, "Request headers", target)
	case TargetResponseHeaders:
		unredactedValue, err = rve.extractResponseHeaders(w, target) // nil-safe; see issue #144
	case TargetResponseBody:
		unredactedValue, err = rve.extractResponseBody(w, target)
	case TargetFileName:
		unredactedValue, extra, err = rve.extractFileName(r, target)
	case TargetFileMIMEType:
		unredactedValue, extra, err = rve.extractFileMIMEType(r, target)
	case TargetCookies:
		unredactedValue, extra, err = rve.extractAllCookies(r, "No cookies found", target)
	case TargetContentType:
		unredactedValue, extra, _ = rve.extractDynamicHeader(r.Header, "Content-Type", target)
		err = rve.checkEmpty(unredactedValue, target, "Content-Type header not found")
	case TargetURL:
		unredactedValue = r.URL.String()
		err = rve.checkEmpty(unredactedValue, target, "URL could not be extracted")
	default:
		// Dynamic targets. The prefix is matched case-insensitively, as
		// docs/rules.md documents; the argument after it keeps its case.
		// Matching the prefix case-sensitively left "headers:User-Agent" and
		// "Cookies:session" as unknown targets that silently never matched.
		prefix, arg := dynamicTarget(target)
		switch prefix {
		case TargetHeadersPrefix:
			unredactedValue, extra, err = rve.extractDynamicHeader(r.Header, arg, target)
		case TargetResponseHeadersPrefix:
			if w == nil {
				return "", nil, errExtractTargetNotHere
			}
			unredactedValue, extra, err = rve.extractDynamicResponseHeader(w.Header(), arg, target)
		case TargetCookiesPrefix:
			unredactedValue, extra, err = rve.extractDynamicCookie(r, arg, target)
		case TargetURLParamPrefix:
			unredactedValue, extra, err = rve.extractURLParam(r.URL, arg, target)
		case TargetJSONPathPrefix:
			unredactedValue, err = rve.extractValueForJSONPath(r, arg, target)
		default:
			rve.logger.Warn("Unknown extraction target", zap.String("target", target))
			return "", nil, fmt.Errorf("unknown extraction target: %s", target)
		}
	}
	if err != nil {
		return "", nil, err
	}

	// Redact sensitive fields before returning the value (as before)
	value := rve.RedactValueIfSensitive(target, unredactedValue)

	// Log the extracted value (redacted if necessary)
	rve.logger.Debug("Extracted value",
		zap.String("target", target),
		zap.String("value", value), // Log the potentially redacted value
	)

	// Return the unredacted value for rule matching
	return unredactedValue, extra, nil
}

// Helper function to check for empty value and log debug message if empty
func (rve *RequestValueExtractor) checkEmpty(value string, target, message string) error {
	if value == "" {
		rve.logger.Debug(message, zap.String("target", target))
		return errExtractValueEmpty
	}
	return nil
}

// Helper function to log debug message if value is empty
func (rve *RequestValueExtractor) logIfEmpty(value string, target string, message string) {
	if value == "" {
		rve.logger.Debug(message, zap.String("target", target))
	}
}

// Helper function to extract body
// bodyBufferKey carries the buffered request body (the inspection window) in the
// request context. ServeHTTP captures the body once via captureRequestBody, so
// extraction reads it here without draining r.Body -- the body the upstream
// still needs.
type bodyBufferKey struct{}

// bodyOverflowKey carries a bool in the request context indicating the request
// body exceeded the inspection window (only its prefix was inspected). ServeHTTP
// reads it to fail closed when block_oversize_request_body is set.
type bodyOverflowKey struct{}

// bufferRequestBody reads up to limit bytes of the request body for inspection
// and rebuilds r.Body so the full body still reaches downstream and the upstream
// proxy. It returns the inspection window (at most limit bytes).
//
// A body within the limit is made fully re-readable (bytes.Reader) with GetBody
// set, so the upstream and its retries get the exact bytes. A larger body is
// forwarded whole -- the buffered prefix followed by the un-read remainder --
// while only the prefix is inspected; GetBody is left unset because that tail is
// a one-shot stream.
//
// This replaces the previous restore, which spliced an already-consumed r.Body
// into an io.MultiReader. The reconstructed stream stopped yielding the bytes
// while r.ContentLength kept its original value, so the upstream saw
// "ContentLength=N with Body length 0", broke the connection, and every POST
// carrying a body failed with a 502.
func bufferRequestBody(r *http.Request, limit int64) (bodyBytes []byte, overflow bool, err error) {
	// Read the inspection window plus one byte, to learn whether the body
	// exceeded the window without discarding the overflow.
	buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(buf)) <= limit {
		_ = r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(buf))
		r.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(buf)), nil
		}
		return buf, false, nil
	}
	// Body exceeds the inspection window: forward the full body (buffered prefix +
	// un-read remainder) but inspect only the window, and report the overflow so
	// the caller can fail closed if the operator set block_oversize_request_body.
	// The original body keeps streaming after the buffered bytes, and its Closer
	// is preserved.
	inspected := buf[:limit]
	original := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(buf), original), original}
	return inspected, true, nil
}

// readAndRestoreBody buffers the body against the extractor's maxBodySize. It is
// the fallback for extraction paths that were not pre-buffered by ServeHTTP
// (e.g. a direct unit test). The overflow flag is not surfaced on this path;
// ServeHTTP's captureRequestBody handles the fail-closed policy.
func (rve *RequestValueExtractor) readAndRestoreBody(r *http.Request) ([]byte, error) {
	buf, _, err := bufferRequestBody(r, rve.maxBodySize)
	return buf, err
}

func (rve *RequestValueExtractor) extractBody(r *http.Request, target string) (string, error) {
	if r.Body == nil {
		rve.logger.Warn("Request body is nil", zap.String("target", target))
		return "", errExtractTargetAbsent
	}
	if r.ContentLength == 0 {
		rve.logger.Debug("Request body is empty", zap.String("target", target))
		return "", errExtractValueEmpty
	}
	// ServeHTTP buffers the body up front and stashes the inspection window in
	// the context; read it there so extraction never drains the body the
	// upstream will read.
	if buf, ok := r.Context().Value(bodyBufferKey{}).([]byte); ok {
		return string(buf), nil
	}
	// Fallback (a caller that did not pre-buffer, e.g. a direct unit test):
	// consume once and restore.
	bodyBytes, err := rve.readAndRestoreBody(r)
	if err != nil {
		rve.logger.Error("Failed to read request body", zap.Error(err))
		return "", fmt.Errorf("failed to read request body for target %s: %w", target, err)
	}
	return string(bodyBytes), nil
}

// Helper function to extract all headers
func (rve *RequestValueExtractor) extractAllHeaders(header http.Header, logMessage, target string) (string, error) {
	if len(header) == 0 {
		rve.logger.Debug(logMessage+" are empty", zap.String("target", target))
		return "", errExtractValueEmpty
	}
	headers := make([]string, 0)
	for name, values := range header {
		headers = append(headers, fmt.Sprintf("%s: %s", name, strings.Join(values, ",")))
	}
	return strings.Join(headers, "; "), nil
}

// extractResponseHeaders returns the full response header set. Response targets
// are only populated in Phase 3/4; when a rule file places RESPONSE_HEADERS in
// an earlier phase (several OWASP CRS rules do, e.g. 950010), handlePhase passes
// a nil writer, so this must degrade to an error rather than dereference nil.
// See issue #144.
func (rve *RequestValueExtractor) extractResponseHeaders(w http.ResponseWriter, target string) (string, error) {
	if w == nil {
		return "", errExtractTargetNotHere
	}
	return rve.extractAllHeaders(w.Header(), "Response headers", target)
}

// Helper function to extract response body (for phase 4)
func (rve *RequestValueExtractor) extractResponseBody(w http.ResponseWriter, target string) (string, error) {
	if w == nil {
		return "", errExtractTargetNotHere
	}
	recorder, ok := w.(*responseRecorder)
	if !ok || recorder == nil {
		return "", errExtractTargetNotHere
	}
	if recorder.body.Len() == 0 {
		rve.logger.Debug("Response body is empty", zap.String("target", target))
		return "", errExtractValueEmpty
	}
	return recorder.BodyString(), nil
}

// uploadedFiles returns the file name and the Content-Type of every file part
// of a multipart/form-data request body.
//
// Nothing in the request path calls ParseMultipartForm, so r.MultipartForm was
// always nil and FILE_NAME and FILE_MIME_TYPE never matched: an upload of
// shell.php passed every file-name rule. The parts are now read from the body
// window ServeHTTP already buffered, headers only: no part is stored, in memory
// or on disk. The file name is taken as the client sent it, not through
// Part.FileName, which keeps only the base name and would hide "../" from the
// path traversal rules.
func uploadedFiles(r *http.Request) (names, types []string) {
	if r.MultipartForm != nil && r.MultipartForm.File != nil {
		for _, files := range r.MultipartForm.File {
			for _, f := range files {
				names = append(names, f.Filename)
				types = append(types, f.Header.Get("Content-Type"))
			}
		}
		return names, types
	}
	buf, ok := r.Context().Value(bodyBufferKey{}).([]byte)
	if !ok || len(buf) == 0 {
		return nil, nil
	}
	for _, boundary := range multipartBoundaries(r.Header.Get("Content-Type")) {
		mr := multipart.NewReader(bytes.NewReader(buf), boundary)
		for {
			part, err := mr.NextRawPart()
			if err != nil {
				// io.EOF, or a body cut at the inspection window: keep what was read.
				break
			}
			if fileNames, isFile := dispositionFileNames(part.Header.Get("Content-Disposition")); isFile {
				names = append(names, fileNames...)
				types = append(types, part.Header.Get("Content-Type"))
			}
		}
		phpNames, phpTypes := phpUploads(buf, boundary)
		names = append(names, phpNames...)
		types = append(types, phpTypes...)
	}
	return names, types
}

// asciiLower lowercases the ASCII letters of s and keeps every other byte, so
// a position found in the result is the same position in s. strings.ToLower
// does not keep the length: an invalid UTF-8 byte becomes U+FFFD (three bytes)
// and some letters lowercase to a longer sequence, so a client could shift a
// parameter away from where it was found, or past the end of the header.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// maxMultipartBoundaries bounds how many boundaries one request body is read
// with, so a Content-Type full of "boundary" cannot multiply the work without
// limit.
const maxMultipartBoundaries = 8

// multipartBoundaries returns every boundary a backend may read a
// multipart/form-data body with. Go's mime.ParseMediaType rejects a header
// with two boundary parameters, a parameter without "=", or a boundary holding
// "," or "@", and then no file was inspected. PHP 8.3 accepts all of them: it
// takes the first "boundary" in the header, even inside a longer parameter
// name, reads from the next "=" with any spaces, removes double quotes, and
// otherwise ends the value at "," or ";". The boundary Go parses comes first,
// then each occurrence read the way PHP reads it, and the body is read once
// per distinct boundary. The body is an upload if Go or PHP reads its media
// type as multipart/form-data.
func multipartBoundaries(contentType string) []string {
	mediaType, _, _ := strings.Cut(contentType, ";")
	if asciiLower(strings.TrimSpace(mediaType)) != "multipart/form-data" && !phpIsFormData(contentType) {
		return nil
	}
	var out []string
	add := func(b string) {
		if b != "" && len(out) < maxMultipartBoundaries && !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	if _, params, err := mime.ParseMediaType(contentType); err == nil {
		add(params["boundary"])
	}
	lower := asciiLower(contentType)
	for i := 0; len(out) < maxMultipartBoundaries; {
		k := strings.Index(lower[i:], "boundary")
		if k < 0 {
			break
		}
		i += k + len("boundary")
		eq := strings.IndexByte(contentType[i:], '=')
		if eq < 0 {
			break
		}
		v := contentType[i+eq+1:]
		if strings.HasPrefix(v, `"`) {
			v, _, _ = strings.Cut(v[1:], `"`)
		} else if end := strings.IndexAny(v, ",;"); end >= 0 {
			v = v[:end]
		}
		add(v)
		add(strings.TrimSpace(v))
	}
	return out
}

// dispositionFileNames returns every file name a Content-Disposition header
// carries, and whether it names a file at all. A strict parse gives the decoded
// filename (and filename*); a lenient scan adds each filename= value as sent,
// so a header the strict parser rejects, such as one with two filename
// parameters, still has its names inspected.
func dispositionFileNames(cd string) ([]string, bool) {
	var names []string
	isFile := false
	if _, params, err := mime.ParseMediaType(cd); err == nil {
		if v, ok := params["filename"]; ok {
			names = append(names, v)
			isFile = true
		}
	}
	lower := asciiLower(cd)
	for i := 0; ; {
		k := strings.Index(lower[i:], "filename")
		if k < 0 {
			break
		}
		i += k + len("filename")
		rest := strings.TrimLeft(cd[i:], "* \t")
		if !strings.HasPrefix(rest, "=") {
			continue
		}
		rest = strings.TrimLeft(rest[1:], " \t")
		var v string
		// PHP removes single quotes as well as double quotes.
		if q := rest[:min(1, len(rest))]; q == `"` || q == "'" {
			end := strings.IndexByte(rest[1:], q[0])
			if end < 0 {
				v = rest[1:]
			} else {
				v = rest[1 : 1+end]
			}
		} else {
			v, _, _ = strings.Cut(rest, ";")
			v = strings.TrimSpace(v)
		}
		names = append(names, v)
		isFile = true
	}
	return names, isFile
}

// Helper function to extract the name of every uploaded file. The first is the
// primary value; each further file name is a value too.
func (rve *RequestValueExtractor) extractFileName(r *http.Request, target string) (string, []string, error) {
	names, _ := uploadedFiles(r)
	tv := targetValues{}
	for _, n := range names {
		tv.add(n)
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("No uploaded file name found", zap.String("target", target))
		return "", nil, fmt.Errorf("no files found in multipart form for target: %s", target)
	}
	return tv.result()
}

// Helper function to extract the Content-Type of every uploaded file.
func (rve *RequestValueExtractor) extractFileMIMEType(r *http.Request, target string) (string, []string, error) {
	_, types := uploadedFiles(r)
	tv := targetValues{}
	for _, t := range types {
		tv.add(t)
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("No uploaded file Content-Type found", zap.String("target", target))
		return "", nil, fmt.Errorf("no files found in multipart form for target: %s", target)
	}
	return tv.result()
}

// targetValuesScanLimit is how many values targetValues deduplicates by a
// linear scan before it switches to a set.
const targetValuesScanLimit = 16

// targetValues collects the distinct non-empty values of a target in order.
// Every value is kept and later tested on its own: joining values would let
// an anchored pattern such as ^admin$ miss the one a backend reads. The values
// together are at most about twice as long as the part of the request they
// come from (a header adds its joined lines), and deduplication uses a set
// past targetValuesScanLimit values, so collecting and testing them costs time
// linear in the size of the request.
type targetValues struct {
	values []string
	seen   map[string]struct{}
}

func (tv *targetValues) add(v string) {
	if v == "" {
		return
	}
	if tv.seen != nil {
		if _, dup := tv.seen[v]; dup {
			return
		}
		tv.seen[v] = struct{}{}
		tv.values = append(tv.values, v)
		return
	}
	for _, have := range tv.values {
		if have == v {
			return
		}
	}
	tv.values = append(tv.values, v)
	if len(tv.values) > targetValuesScanLimit {
		tv.seen = make(map[string]struct{}, 2*len(tv.values))
		for _, have := range tv.values {
			tv.seen[have] = struct{}{}
		}
	}
}

// result returns the primary value and the rest, or errExtractTargetAbsent
// when there is none. extra is nil for a single value.
func (tv *targetValues) result() (string, []string, error) {
	values := tv.values
	switch len(values) {
	case 0:
		return "", nil, errExtractTargetAbsent
	case 1:
		return values[0], nil, nil
	default:
		return values[0], values[1:], nil
	}
}

// cgiHeaderNameEqual reports whether two header names reach a CGI or FastCGI
// application as the same variable: the name is upper-cased and "-" becomes
// "_" (Caddy's php_fastcgi does this, as does nginx), so "X_Original_URL" and
// "X-Original-URL" both arrive as HTTP_X_ORIGINAL_URL. Comparison is ASCII
// only and does not allocate.
func cgiHeaderNameEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'a' && x <= 'z' {
			x -= 'a' - 'A'
		}
		if y >= 'a' && y <= 'z' {
			y -= 'a' - 'A'
		}
		if x == '-' {
			x = '_'
		}
		if y == '-' {
			y = '_'
		}
		if x != y {
			return false
		}
	}
	return true
}

// Helper function to extract dynamic header value.
//
// The primary value is the first line of the header, as r.Header.Get returns
// it. Every further line of the same header is also a value, and so is every
// line of a header whose name only differs in case or in "-" against "_": Go
// keeps "X_Forwarded_Host" apart from "X-Forwarded-Host", but a CGI or FastCGI
// backend sees both as one variable. When a header has more than one line, the
// lines joined with ", " are a value too, the way Caddy's FastCGI transport
// and most frameworks combine them.
func (rve *RequestValueExtractor) extractDynamicHeader(header http.Header, headerName, target string) (string, []string, error) {
	tv := targetValues{}
	lines := header.Values(headerName)
	for _, v := range lines {
		tv.add(v)
	}
	canonical := http.CanonicalHeaderKey(headerName)
	var names []string
	for name := range header {
		if name != canonical && cgiHeaderNameEqual(name, headerName) {
			names = append(names, name)
		}
	}
	// Sorted, so the joined value does not depend on map order.
	slices.Sort(names)
	var other []string
	for _, name := range names {
		other = append(other, header[name]...)
	}
	for _, v := range other {
		tv.add(v)
	}
	if len(lines)+len(other) > 1 {
		tv.add(strings.Join(append(lines[:len(lines):len(lines)], other...), ", "))
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("Header not found", zap.String("header", headerName), zap.String("target", target))
	}
	return tv.result()
}

// Helper function to extract dynamic response header value (for phase 3). Every
// line of the header is a value; the first is the primary value.
func (rve *RequestValueExtractor) extractDynamicResponseHeader(header http.Header, headerName, target string) (string, []string, error) {
	if header == nil {
		return "", nil, errExtractTargetNotHere
	}
	tv := targetValues{}
	for _, v := range header.Values(headerName) {
		tv.add(v)
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("Response header not found", zap.String("header", headerName), zap.String("target", target))
	}
	return tv.result()
}

// rawCookiePairs returns every "name=value" pair of the request's Cookie header
// lines as the client sent it. Each line is split on ";" and each pair is
// trimmed the way Go's parser trims it: ASCII white space at both ends, the
// value itself untouched. Lenient backends such as PHP keep pairs that Go's
// strict parser drops, such as a value with a double quote or a backslash, a
// name with characters a cookie name may not contain, or more cookies than Go
// accepts, so the WAF must see them too.
//
// A quoted value can also hold a ";": Python's http.cookies reads a="x;y" as
// one cookie whose value is x;y, where a split on ";" yields a="x and y". So a
// line with a double quote is split a second time, honouring the quotes, and
// every pair of that split which holds a ";" is returned after the line's
// other pairs.
func rawCookiePairs(h http.Header) []string {
	lines := h["Cookie"]
	if len(lines) == 0 {
		return nil
	}
	var pairs []string
	for _, line := range lines {
		for rest := line; rest != ""; {
			var part string
			part, rest, _ = strings.Cut(rest, ";")
			if part = textproto.TrimString(part); part != "" {
				pairs = append(pairs, part)
			}
		}
		if strings.IndexByte(line, '"') >= 0 {
			pairs = appendQuotedCookiePairs(pairs, line)
		}
	}
	return pairs
}

// appendQuotedCookiePairs splits a Cookie line the way Python's http.cookies
// does and appends the pairs that hold a ";", the only ones a plain split on
// ";" does not already return. As there, a value is quoted only when it starts
// with a double quote (after "=" and optional blanks) that is closed later on,
// and a backslash escapes the next byte inside it; a quote anywhere else is an
// ordinary byte, so it cannot join two cookies into one value.
func appendQuotedCookiePairs(pairs []string, line string) []string {
	for start := 0; start < len(line); {
		end := start
		for end < len(line) && line[end] != '=' && line[end] != ';' {
			end++
		}
		if end < len(line) && line[end] == '=' {
			if closed := quotedValueEnd(line, end+1); closed > 0 {
				end = closed
			}
		}
		for end < len(line) && line[end] != ';' {
			end++
		}
		if part := textproto.TrimString(line[start:end]); strings.IndexByte(part, ';') >= 0 {
			pairs = append(pairs, part)
		}
		start = end + 1
	}
	return pairs
}

// quotedValueEnd returns the index just past the closing quote of a quoted
// value that starts at i (after optional blanks), or 0 when the value there is
// not a closed quoted string.
func quotedValueEnd(line string, i int) int {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] != '"' {
		return 0
	}
	for i++; i < len(line); i++ {
		switch line[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
	return 0
}

// phpNameReplacer maps the bytes PHP replaces in a request variable name.
var phpNameReplacer = strings.NewReplacer(".", "_", " ", "_")

// phpVarName returns the name PHP registers a request variable under: leading
// spaces are dropped, an array suffix ("name[...]") is cut, and "." and " "
// become "_". A rule on "a_b" must also see "a.b" and "a b", and a rule on "id"
// must see "id[]".
func phpVarName(name string) string {
	name = strings.TrimLeft(name, " ")
	if i := strings.IndexByte(name, '['); i > 0 {
		name = name[:i]
	}
	if strings.ContainsAny(name, ". ") {
		name = phpNameReplacer.Replace(name)
	}
	return name
}

// requestVarNameMatches reports whether a raw (still percent-encoded) cookie or
// parameter name names the variable a rule asks for, as the name itself, as
// its percent-decoded form, or as the variable PHP registers it under, in any
// letter case: ASP.NET Core looks up query keys and cookie names ignoring case,
// so "ID=" and "Id=" are what it returns for "id".
func requestVarNameMatches(rawName, want string) bool {
	if strings.EqualFold(rawName, want) {
		return true
	}
	decoded := percentDecodeOnce(rawName, true)
	return strings.EqualFold(decoded, want) || strings.EqualFold(phpVarName(decoded), want)
}

// Helper function to extract dynamic cookie value. The primary value is the one
// Go's parser returns for the name; every other value a cookie of that name
// carries in the raw header (a duplicate, a quoted or otherwise invalid value,
// a percent-encoded or PHP-mangled name, a quoted value holding a ";") is a
// value too, as sent and, when quoted, without its quotes.
func (rve *RequestValueExtractor) extractDynamicCookie(r *http.Request, cookieName string, target string) (string, []string, error) {
	tv := targetValues{}
	if cookie, err := r.Cookie(cookieName); err == nil {
		// Kept even when empty: an empty cookie has always been a value.
		tv.values = append(tv.values, cookie.Value)
	}
	for _, pair := range rawCookiePairs(r.Header) {
		name, value, _ := strings.Cut(pair, "=")
		if requestVarNameMatches(textproto.TrimString(name), cookieName) {
			tv.add(value)
			tv.add(unquoteCookieValue(value))
		}
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("Cookie not found", zap.String("cookie", cookieName), zap.String("target", target))
		return "", nil, errExtractTargetAbsent
	}
	return tv.result()
}

// Helper function to extract URL parameter value
//
// The primary value is the one r.URL.Query().Get returns. Every other value of
// the parameter is a value too: a repeated parameter (PHP reads the last
// one, Go the first), an array form ("id[]="), a PHP-mangled name, and a
// pair that Go's strict query parser drops because it holds a ";" or an
// invalid percent escape, which lenient backends keep. Values are
// percent-decoded once and leniently, so a malformed escape stays literal.
func (rve *RequestValueExtractor) extractURLParam(u *url.URL, paramName string, target string) (string, []string, error) {
	tv := targetValues{}
	for _, v := range u.Query()[paramName] {
		tv.add(v)
	}
	consider := func(pair string) {
		name, value, _ := strings.Cut(pair, "=")
		if requestVarNameMatches(name, paramName) {
			tv.add(percentDecodeOnce(value, true))
		}
	}
	for rest := u.RawQuery; rest != ""; {
		var pair string
		pair, rest, _ = strings.Cut(rest, "&")
		consider(pair)
		// Some backends also split on ";". Go drops such a pair whole.
		if strings.IndexByte(pair, ';') >= 0 {
			for _, sub := range strings.Split(pair, ";") {
				consider(sub)
			}
		}
	}
	if len(tv.values) == 0 {
		rve.logger.Debug("URL parameter not found",
			zap.String("parameter", paramName),
			zap.String("target", target),
			zap.String("available_params", u.RawQuery)) // Log available params for debugging
		return "", nil, fmt.Errorf("url parameter '%s' not found for target: %s", paramName, target)
	}
	return tv.result()
}

// Helper function to extract value for JSON Path
func (rve *RequestValueExtractor) extractValueForJSONPath(r *http.Request, jsonPath string, target string) (string, error) {
	if r.Body == nil {
		rve.logger.Warn("Request body is nil", zap.String("target", target))
		return "", errExtractTargetAbsent
	}
	if r.ContentLength == 0 {
		rve.logger.Debug("Request body is empty", zap.String("target", target))
		return "", errExtractValueEmpty
	}

	bodyBytes, ok := r.Context().Value(bodyBufferKey{}).([]byte)
	if !ok {
		var err error
		bodyBytes, err = rve.readAndRestoreBody(r)
		if err != nil {
			rve.logger.Error("Failed to read request body", zap.Error(err))
			return "", fmt.Errorf("failed to read request body for JSON_PATH target %s: %w", target, err)
		}
	}

	// Use helper method to dynamically extract value based on JSON path (e.g., 'data.items.0.name').
	unredactedValue, err := rve.extractJSONPath(string(bodyBytes), jsonPath)
	if err != nil {
		rve.logger.Debug("Failed to extract value from JSON path", zap.String("target", target), zap.String("path", jsonPath), zap.Error(err))
		return "", fmt.Errorf("failed to extract from JSON path '%s': %w", jsonPath, err)
	}
	return unredactedValue, nil
}

// Helper function to redact value if target is sensitive
func (rve *RequestValueExtractor) RedactValueIfSensitive(target string, value string) string {
	if !rve.redactSensitiveData {
		return value
	}
	lowerTarget := strings.ToLower(target)
	for _, sensitive := range sensitiveTargets {
		if strings.Contains(lowerTarget, sensitive) {
			return "REDACTED"
		}
	}
	// The target name alone misses secrets that ride inside a generic target (a
	// token in ARGS, a password in BODY, an Authorization header inside the full
	// HEADERS blob), so also redact when the value itself carries a sensitive key.
	if valueLooksSensitive(value) {
		return "REDACTED"
	}
	return value
}

// valueLooksSensitive reports whether value carries a secret regardless of the
// target it came from: one of the sensitive key names immediately followed by an
// assignment/separator (e.g. "password=", "token:", or the JSON form
// "\"apikey\":"). It errs toward redacting the whole value once such a marker is
// present rather than leaking part of it.
func valueLooksSensitive(value string) bool {
	lower := strings.ToLower(value)
	for _, key := range sensitiveTargets {
		if strings.Contains(lower, key+"=") || strings.Contains(lower, key+":") {
			return true
		}
	}
	return false
}

// unquoteCookieValue strips the double quotes around a cookie value, as Go's
// parser does before it returns the value.
func unquoteCookieValue(v string) string {
	if len(v) > 1 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

// rawPairIsParsed reports whether a raw "name=value" pair is the cookie Go
// returned, compared without allocating.
func rawPairIsParsed(pair string, c *http.Cookie) bool {
	name, value, _ := strings.Cut(pair, "=")
	// Go trims the name but not the value ("a= b" is the cookie a with value " b").
	return textproto.TrimString(name) == c.Name && unquoteCookieValue(value) == c.Value
}

// Helper function to extract all cookies.
//
// Every cookie is a value of its own, "name=value", and is tested alone, as
// ModSecurity tests each cookie. The cookies were joined into one
// "name=value; name=value" string, so the "; " between two cookies completed
// patterns written for a single value: the CRS rule 942540 (a quote followed by
// ";") matched two ordinary cookies whose values end in a quote.
//
// The cookies Go's parser accepts come first, in order, with the value as Go
// returns it (quotes removed). Go drops a cookie it considers invalid (a double
// quote or backslash in the value, a byte outside ASCII, a name with a
// character a token may not hold) and returns no cookie at all past its count
// limit, but the raw header still reaches the backend and lenient backends
// keep those cookies, so every raw pair Go did not return follows, as sent.
func (rve *RequestValueExtractor) extractAllCookies(r *http.Request, logMessage string, target string) (string, []string, error) {
	cookies := r.Cookies()
	raw := rawCookiePairs(r.Header)
	tv := targetValues{}
	for _, cookie := range cookies {
		tv.add(cookie.Name + "=" + cookie.Value)
	}
	// Go returns the cookies it accepts in the order they were sent, so the
	// parsed list is a subsequence of the raw pairs and one pass finds the
	// pairs it left out.
	j := 0
	for _, pair := range raw {
		if j < len(cookies) && rawPairIsParsed(pair, cookies[j]) {
			j++
			continue
		}
		tv.add(pair)
	}
	if len(tv.values) == 0 {
		rve.logger.Debug(logMessage, zap.String("target", target))
		return "", nil, fmt.Errorf("%s for target: %s", logMessage, target)
	}
	return tv.result()
}

// Helper function for JSON path extraction
func (rve *RequestValueExtractor) extractJSONPath(jsonStr string, jsonPath string) (string, error) {
	// Validate input JSON string
	if jsonStr == "" {
		return "", fmt.Errorf("json string is empty")
	}
	// Validate JSON path
	if jsonPath == "" {
		return "", fmt.Errorf("json path is empty")
	}

	// Unmarshal JSON string into an interface{}
	var jsonData interface{}
	if err := json.Unmarshal([]byte(jsonStr), &jsonData); err != nil {
		return "", fmt.Errorf("failed to unmarshal JSON: %w", err)
	}
	// Check if JSON data is valid
	if jsonData == nil {
		return "", fmt.Errorf("invalid json data")
	}

	// Split JSON path into parts (e.g., "data.items.0.name" -> ["data", "items", "0", "name"])
	pathParts := strings.Split(jsonPath, ".")
	current := jsonData

	// Traverse the JSON structure using the path parts
	for _, part := range pathParts {
		if current == nil {
			return "", fmt.Errorf("invalid json path: part '%s' not found in path '%s'", part, jsonPath)
		}

		switch value := current.(type) {
		case map[string]interface{}:
			// If the current value is a map, look for the key
			if next, ok := value[part]; ok {
				current = next
			} else {
				return "", fmt.Errorf("invalid json path: key '%s' not found in path '%s'", part, jsonPath)
			}
		case []interface{}:
			// If the current value is an array, parse the index
			index, err := strconv.Atoi(part)
			if err != nil || index < 0 || index >= len(value) {
				return "", fmt.Errorf("invalid json path: index '%s' is out of bounds or invalid in path '%s'", part, jsonPath)
			}
			current = value[index]
		default:
			// If the current value is neither a map nor an array, the path is invalid
			return "", fmt.Errorf("invalid json path: unexpected type at part '%s' in path '%s'", part, jsonPath)
		}
	}

	// Check if the final value is nil
	if current == nil {
		return "", fmt.Errorf("invalid json path: value is nil at path '%s'", jsonPath)
	}

	// Convert the final value to a string
	switch v := current.(type) {
	case string:
		return v, nil
	case int, int64, float64, bool:
		return fmt.Sprintf("%v", v), nil
	default:
		// For complex types (e.g., maps, arrays), marshal them back to JSON
		jsonBytes, err := json.Marshal(v)
		if err != nil {
			return "", fmt.Errorf("failed to marshal JSON value at path '%s': %w", jsonPath, err)
		}
		return string(jsonBytes), nil
	}
}
