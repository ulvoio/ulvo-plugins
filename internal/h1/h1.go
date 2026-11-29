// Package h1 is the small HTTP/1.1 the SDK and the nginx adapter speak over
// Unix sockets: one request per connection, bodies with Content-Length (a
// response may also be chunked), bounded sizes. It exists so that the
// adapter does not link net/http, which brings crypto/tls and HTTP/2 for what
// is plain HTTP/1.1 between local processes. It is strict on purpose: any
// framing that is not exactly what it expects is an error and the
// connection is closed, never guessed at.
package h1

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"strconv"
	"strings"
)

// Methods the SDK uses.
const (
	MethodGet    = "GET"
	MethodPost   = "POST"
	MethodPut    = "PUT"
	MethodDelete = "DELETE"
)

// Limits of a message head. They are checked while the bytes are read, before
// anything is parsed.
const (
	MaxHeaderBytes = 64 << 10
	MaxHeaderCount = 64
	// bufSize is the size of the read buffer; a single line may not be longer.
	bufSize = 16 << 10
)

var (
	// ErrMalformed marks a message that breaks the rules of this package.
	ErrMalformed = errors.New("h1: malformed message")
	// ErrTooLarge marks a head or a body over its limit.
	ErrTooLarge = errors.New("h1: message too large")
)

// Header holds header fields by canonical name.
type Header = textproto.MIMEHeader

func malformed(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, a...))
}

func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// badByte reports whether c may not appear in a head: controls other than a
// tab, DEL. (CR, LF and NUL are controls.)
func badByte(c byte) bool { return (c < 0x20 && c != '\t') || c == 0x7f }

// validTarget reports whether s is fit for a request line: an absolute path
// without space or control bytes.
func validTarget(s string) bool {
	if s == "" || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func validValue(s string) bool {
	for i := 0; i < len(s); i++ {
		if badByte(s[i]) {
			return false
		}
	}
	return true
}

// readLine returns the next line without its CRLF. A bare LF, a bare CR, a
// NUL or another control byte is an error, and so is a line longer than the
// buffer.
func readLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return nil, ErrTooLarge
		}
		return nil, err
	}
	n := len(line)
	if n < 2 || line[n-2] != '\r' {
		return nil, malformed("line without CRLF")
	}
	line = line[:n-2]
	for _, c := range line {
		if badByte(c) {
			return nil, malformed("control byte in head")
		}
	}
	return line, nil
}

// readHead reads the start line and the header fields up to the empty line.
// The size and the count are capped as the bytes arrive; a folded line is an
// error.
func readHead(br *bufio.Reader) (string, Header, error) {
	total := 0
	var start string
	h := Header{}
	count := 0
	for first := true; ; first = false {
		line, err := readLine(br)
		if err != nil {
			return "", nil, err
		}
		total += len(line) + 2
		if total > MaxHeaderBytes {
			return "", nil, ErrTooLarge
		}
		if first {
			if len(line) == 0 {
				return "", nil, malformed("empty start line")
			}
			start = string(line)
			continue
		}
		if len(line) == 0 {
			return start, h, nil
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", nil, malformed("folded header")
		}
		if count++; count > MaxHeaderCount {
			return "", nil, ErrTooLarge
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 || !isToken(string(line[:colon])) {
			return "", nil, malformed("bad header field")
		}
		name := textproto.CanonicalMIMEHeaderKey(string(line[:colon]))
		h[name] = append(h[name], strings.Trim(string(line[colon+1:]), " \t"))
	}
}

// contentLength returns the declared length: exactly one field, digits only,
// at most max. present is false when there is none.
func contentLength(h Header, max int) (n int, present bool, err error) {
	vs := h["Content-Length"]
	switch len(vs) {
	case 0:
		return 0, false, nil
	case 1:
	default:
		return 0, false, malformed("more than one Content-Length")
	}
	v := vs[0]
	if v == "" || len(v) > 10 {
		return 0, false, malformed("bad Content-Length")
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return 0, false, malformed("bad Content-Length")
		}
	}
	u, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, false, malformed("bad Content-Length")
	}
	if u > uint64(max) {
		return 0, true, ErrTooLarge
	}
	return int(u), true, nil
}

// readChunked decodes a chunked body of at most max bytes. Chunk extensions
// and trailers are not accepted. A body that ends early is an error.
func readChunked(br *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		line, err := readLine(br)
		if err != nil {
			return nil, noEOF(err)
		}
		if len(line) == 0 || len(line) > 8 {
			return nil, malformed("bad chunk size")
		}
		for _, c := range line {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return nil, malformed("bad chunk size")
			}
		}
		size, _ := strconv.ParseUint(string(line), 16, 32)
		if size == 0 {
			end, err := readLine(br)
			if err != nil {
				return nil, noEOF(err)
			}
			if len(end) != 0 {
				return nil, malformed("trailer in chunked body")
			}
			return out, nil
		}
		if size > uint64(max-len(out)) {
			return nil, ErrTooLarge
		}
		at := len(out)
		out = append(out, make([]byte, size)...)
		if _, err := readFull(br, out[at:]); err != nil {
			return nil, err
		}
		end, err := readLine(br)
		if err != nil {
			return nil, noEOF(err)
		}
		if len(end) != 0 {
			return nil, malformed("chunk without CRLF")
		}
	}
}

func readFull(br *bufio.Reader, p []byte) (int, error) {
	n := 0
	for n < len(p) {
		m, err := br.Read(p[n:])
		n += m
		if err != nil {
			return n, noEOF(err)
		}
	}
	return n, nil
}

// noEOF turns an end of input in the middle of a message into an error that
// says so.
func noEOF(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: message ends early", ErrMalformed)
	}
	return err
}

func headerLines(h Header) ([]byte, error) {
	var b bytes.Buffer
	for k, vs := range h {
		if !isToken(k) {
			return nil, malformed("bad header name %q", k)
		}
		for _, v := range vs {
			if !validValue(v) {
				return nil, malformed("bad header value for %s", k)
			}
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	return b.Bytes(), nil
}
