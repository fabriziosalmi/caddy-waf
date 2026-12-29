package caddywaf

import (
	"bytes"
	"strings"
)

// This file reads a multipart/form-data body the way PHP 8.3 does
// (main/SAPI.c and main/rfc1867.c), so FILE_NAME and FILE_MIME_TYPE see every
// file PHP would store, also where Go's parser reads the body differently or
// gives up. Each function names the PHP function it follows.

// phpFillUnit is FILLUNIT in rfc1867.c: PHP reads lines through a buffer of
// this size, or of the boundary length plus 6 if that is larger.
const phpFillUnit = 5 * 1024

// isCSpace reports whether c is a space for C's isspace in the C locale.
func isCSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}

func trimLeftCSpace(s string) string {
	for len(s) > 0 && isCSpace(s[0]) {
		s = s[1:]
	}
	return s
}

// phpIsFormData follows sapi_read_post_data: the media type ends at the first
// ";", "," or space, and is compared in lowercase. PHP reads
// "multipart/form-data, boundary=x" and "multipart/form-data boundary=x" as
// uploads, while Go rejects both.
func phpIsFormData(contentType string) bool {
	if i := strings.IndexAny(contentType, ";, "); i >= 0 {
		contentType = contentType[:i]
	}
	return asciiLower(contentType) == "multipart/form-data"
}

// phpGetword follows php_ap_getword: the text up to stop, skipping over
// quoted parts (a backslash escapes the quote inside them), and the rest after
// every stop that follows.
func phpGetword(line string, stop byte) (word, rest string) {
	pos := 0
	for pos < len(line) && line[pos] != stop {
		if q := line[pos]; q == '"' || q == '\'' {
			pos++
			for pos < len(line) && line[pos] != q {
				if line[pos] == '\\' && pos+1 < len(line) && line[pos+1] == q {
					pos += 2
				} else {
					pos++
				}
			}
			if pos < len(line) {
				pos++
			}
		} else {
			pos++
		}
	}
	if pos == len(line) {
		return line, ""
	}
	word = line[:pos]
	for pos < len(line) && line[pos] == stop {
		pos++
	}
	return word, line[pos:]
}

// phpSubstringConf follows substring_conf: up to the closing quote (or the
// end), where a backslash escapes a backslash, or the quote.
func phpSubstringConf(s string, quote byte) string {
	var b strings.Builder
	for i := 0; i < len(s) && (quote == 0 || s[i] != quote); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || (quote != 0 && s[i+1] == quote)) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// phpGetwordConf follows php_ap_getword_conf: after any space, a value in
// double or single quotes, or else the text up to the next space.
func phpGetwordConf(s string) string {
	s = trimLeftCSpace(s)
	if s == "" {
		return ""
	}
	if s[0] == '"' || s[0] == '\'' {
		return phpSubstringConf(s[1:], s[0])
	}
	end := 0
	for end < len(s) && !isCSpace(s[end]) {
		end++
	}
	return phpSubstringConf(s[:end], 0)
}

// phpBasename follows php_ap_basename: what follows the last "/" or "\".
func phpBasename(path string) string {
	return path[strings.LastIndexAny(path, `/\`)+1:]
}

// phpDispositionFileNames returns every filename parameter of a
// Content-Disposition value as rfc1867_post_handler reads it, each as sent
// (PHP's full_path) and as PHP stores it (its base name). PHP keeps the last
// filename parameter; every one is returned.
func phpDispositionFileNames(cd string) []string {
	var names []string
	cd = trimLeftCSpace(cd)
	for cd != "" {
		var pair string
		pair, cd = phpGetword(cd, ';')
		cd = trimLeftCSpace(cd)
		if !strings.Contains(pair, "=") {
			continue
		}
		key, value := phpGetword(pair, '=')
		if asciiLower(key) != "filename" {
			continue
		}
		if name := phpGetwordConf(value); name != "" {
			names = append(names, name, phpBasename(name))
		}
	}
	return names
}

// phpLines splits one line of the body (without its "\n") the way PHP's
// get_line returns it: a line that does not fit the buffer comes in pieces of
// bufsize bytes, and the piece that ends at the "\n" loses one "\r". A NUL
// byte ends each piece, as in C.
func phpLines(raw []byte, endsWithLF bool, bufsize int) []string {
	var pieces []string
	for len(raw) >= bufsize {
		pieces = append(pieces, string(raw[:bufsize]))
		raw = raw[bufsize:]
	}
	if endsWithLF {
		pieces = append(pieces, string(bytes.TrimSuffix(raw, []byte("\r"))))
	} else if len(raw) > 0 {
		pieces = append(pieces, string(raw))
	}
	for i, p := range pieces {
		if nul := strings.IndexByte(p, 0); nul >= 0 {
			pieces[i] = p[:nul]
		}
	}
	return pieces
}

// phpBoundaryIn reports whether PHP may find the boundary line in raw. PHP
// compares whole lines with "--" + boundary, but after it stops reading a file
// part early (the file is larger than MAX_FILE_SIZE, a form field the client
// sends, or than upload_max_filesize), it resumes from where it stopped, which
// can be in the middle of a line. So every place where the boundary is
// followed by the end of the line, or by a NUL byte, counts. Only those places
// are compared, at most once per NUL run, so the work stays linear in the line
// even for a long boundary that repeats inside it.
func phpBoundaryIn(raw []byte, delim []byte) bool {
	if bytes.HasSuffix(bytes.TrimSuffix(raw, []byte("\r")), delim) || bytes.HasSuffix(raw, delim) {
		return true
	}
	for i := 0; i < len(raw); {
		nul := bytes.IndexByte(raw[i:], 0)
		if nul < 0 {
			return false
		}
		if bytes.HasSuffix(raw[:i+nul], delim) {
			return true
		}
		i += nul + 1
		for i < len(raw) && raw[i] == 0 {
			i++
		}
	}
	return false
}

// phpHeader is one Content-Disposition or Content-Type header of a part, with
// the lines PHP appends to it.
type phpHeader struct {
	disposition bool
	value       strings.Builder
}

// phpUploads returns the file names and Content-Types of the parts PHP reads
// from body with boundary, following multipart_buffer_headers. After a
// boundary line come header lines up to an empty one. A line that starts with
// a space, or has no ":", is appended to the header before it if PHP keeps
// that header (Content-Disposition or Content-Type); a malformed line does not
// stop the reading, as it stops Go's. PHP keeps the first of each header; all
// are read here. One pass over the body: a boundary line among the header
// lines of a part only adds lines that part already reads.
func phpUploads(body []byte, boundary string) (names, types []string) {
	delim := []byte("--" + boundary)
	bufsize := max(phpFillUnit, len(boundary)+6)
	inHeaders := false
	var headers []*phpHeader
	var current *phpHeader
	endPart := func() {
		var partNames, partTypes []string
		for _, h := range headers {
			if h.disposition {
				partNames = append(partNames, phpDispositionFileNames(h.value.String())...)
			} else {
				partTypes = append(partTypes, h.value.String())
			}
		}
		if len(partNames) > 0 {
			names = append(names, partNames...)
			types = append(types, partTypes...)
		}
		inHeaders, headers, current = false, nil, nil
	}
	for rest := body; len(rest) > 0; {
		raw, after, endsWithLF := bytes.Cut(rest, []byte("\n"))
		rest = after
		if !inHeaders {
			inHeaders = phpBoundaryIn(raw, delim)
			continue
		}
		pieces := phpLines(raw, endsWithLF, bufsize)
		for i, line := range pieces {
			if line == "" {
				endPart()
				// A piece that starts with a NUL byte ended the headers inside
				// a long line: the rest of the line is part data, where PHP
				// may stop early. Only the last piece can be shorter than
				// bufsize, so piece i starts at i*bufsize.
				if start := (i + 1) * bufsize; start < len(raw) {
					inHeaders = phpBoundaryIn(raw[start:], delim)
				}
				break
			}
			colon := strings.IndexByte(line, ':')
			if isCSpace(line[0]) || colon < 0 {
				if current != nil {
					current.value.WriteString(line)
				}
				continue
			}
			current = nil
			switch asciiLower(line[:colon]) {
			case "content-disposition":
				current = &phpHeader{disposition: true}
			case "content-type":
				current = &phpHeader{}
			}
			if current != nil {
				current.value.WriteString(trimLeftCSpace(line[colon+1:]))
				headers = append(headers, current)
			}
		}
	}
	if inHeaders {
		endPart()
	}
	return names, types
}
