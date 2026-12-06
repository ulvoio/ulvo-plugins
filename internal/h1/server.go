package h1

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrServerClosed is returned by Serve after Shutdown or Close.
var ErrServerClosed = errors.New("h1: server closed")

// Request is one request, read completely.
type Request struct {
	Method string
	Path   string // the target without a query
	Query  string // the raw query, without the "?"
	Header Header
	// Body is the body; BodyErr is set when it could not be read (too
	// large, too slow, cut short): then Body is nil.
	Body    []byte
	BodyErr error
	ctx     context.Context
	n       int
}

// Context is cancelled when the peer closes the connection and when the
// server's base context is.
func (r *Request) Context() context.Context { return r.ctx }

// Server answers one request per connection and closes it.
type Server struct {
	Handler func(w *ResponseWriter, r *Request)
	// BaseContext is the parent of every request context.
	BaseContext context.Context
	// HeaderTimeout bounds the read of the head, BodyTimeout the read of the
	// body.
	HeaderTimeout, BodyTimeout time.Duration
	// MaxBody is the largest body read; a declared length over it is BodyErr.
	MaxBody int

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	ln     net.Listener
	wg     sync.WaitGroup
}

// Serve accepts connections on ln until it fails or the server is closed.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	if s.closed {
		// Shutdown came before the listener was stored.
		_ = ln.Close()
	}
	s.mu.Unlock()
	for {
		conn, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return ErrServerClosed
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return ErrServerClosed
		}
		if s.conns == nil {
			s.conns = map[net.Conn]struct{}{}
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(conn)
	}
}

// Shutdown closes the listener, waits for the running requests until ctx is
// done, then closes what is left.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		s.Close()
		return ctx.Err()
	}
}

// Close closes every connection now.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
}

func (s *Server) serveConn(conn net.Conn) {
	w := &ResponseWriter{conn: conn, bw: bufio.NewWriter(conn), hdr: Header{}}
	defer func() {
		// A panic in a handler must not end the process: it is process 1 of
		// its container.
		if p := recover(); p != nil {
			slog.Error("h1: handler panic", "panic", fmt.Sprint(p))
			if w.state == 0 {
				w.Send(500, nil)
			}
		}
		_ = conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		s.wg.Done()
	}()
	hto := s.HeaderTimeout
	if hto <= 0 {
		hto = 10 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(hto))
	br := bufio.NewReaderSize(conn, bufSize)
	r, err := s.readRequest(br)
	if err != nil {
		w.refuse()
		return
	}
	base := s.BaseContext
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithCancel(base)
	defer cancel()
	r.ctx = ctx

	bto := s.BodyTimeout
	if bto <= 0 {
		bto = 30 * time.Second
	}
	_ = conn.SetReadDeadline(time.Now().Add(bto))
	r.readBody(br)
	if r.BodyErr == nil {
		_ = conn.SetReadDeadline(time.Time{})
		// Nothing more is sent after the body: a read that returns means the
		// peer is gone.
		go func() {
			var b [1]byte
			_, _ = conn.Read(b[:])
			cancel()
		}()
	}
	s.Handler(w, r)
	w.end()
}

func (s *Server) readRequest(br *bufio.Reader) (*Request, error) {
	start, h, err := readHead(br)
	if err != nil {
		return nil, err
	}
	method, rest, ok1 := strings.Cut(start, " ")
	target, version, ok2 := strings.Cut(rest, " ")
	if !ok1 || !ok2 || !isToken(method) || !validTarget(target) || (version != "HTTP/1.1" && version != "HTTP/1.0") {
		return nil, malformed("bad request line")
	}
	if _, ok := h["Transfer-Encoding"]; ok {
		return nil, malformed("Transfer-Encoding in a request")
	}
	// The length is checked now (one field, digits only); a size over the
	// limit is left to readBody so that the handler can answer for it.
	n, _, err := contentLength(h, s.maxBody())
	if err != nil && !errors.Is(err, ErrTooLarge) {
		return nil, err
	}
	path, query, _ := strings.Cut(target, "?")
	r := &Request{Method: method, Path: path, Query: query, Header: h, n: n, BodyErr: err}
	return r, nil
}

func (s *Server) maxBody() int {
	if s.MaxBody > 0 {
		return s.MaxBody
	}
	return 1 << 20
}

// readBody reads the body announced by Content-Length.
func (r *Request) readBody(br *bufio.Reader) {
	if r.BodyErr != nil {
		return
	}
	// Grown while reading: the declared length is not trusted for the
	// allocation.
	body, err := io.ReadAll(io.LimitReader(br, int64(r.n)))
	if err == nil && len(body) != r.n {
		err = noEOF(io.EOF)
	}
	if err != nil {
		r.BodyErr = err
		return
	}
	r.Body = body
}

var reasons = map[int]string{
	200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 409: "Conflict",
	422: "Unprocessable Entity", 426: "Upgrade Required", 500: "Internal Server Error", 503: "Service Unavailable",
}

// ResponseWriter writes one answer: Send for a whole body with its length, or
// Stream and Write for a chunked body.
type ResponseWriter struct {
	conn    net.Conn
	bw      *bufio.Writer
	hdr     Header
	state   int // 0 nothing sent, 1 whole answer sent, 2 chunked
	err     error
	chunked bool
}

// Header returns the fields sent with the answer. Set them before Send or
// Stream.
func (w *ResponseWriter) Header() Header { return w.hdr }

func (w *ResponseWriter) head(status int, extra string) error {
	lines, err := headerLines(w.hdr)
	if err != nil {
		return err
	}
	w.bw.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " " + reasons[status] + "\r\nConnection: close\r\n")
	w.bw.WriteString(extra)
	_, err = w.bw.Write(lines)
	if err == nil {
		_, err = w.bw.WriteString("\r\n")
	}
	return err
}

// Send answers with a complete body.
func (w *ResponseWriter) Send(status int, body []byte) {
	if w.state != 0 {
		return
	}
	w.state = 1
	if w.err = w.head(status, "Content-Length: "+strconv.Itoa(len(body))+"\r\n"); w.err == nil {
		_, w.err = w.bw.Write(body)
	}
	_ = w.Flush()
}

// Stream starts a chunked answer; the lines of Write follow.
func (w *ResponseWriter) Stream(status int) {
	if w.state != 0 {
		return
	}
	w.state = 2
	w.err = w.head(status, "Transfer-Encoding: chunked\r\n")
	_ = w.Flush()
}

// Write sends p as one chunk. It needs Stream first. An empty p is ignored (a
// chunk of size 0 would end the body).
func (w *ResponseWriter) Write(p []byte) (int, error) {
	if w.state != 2 {
		return 0, errors.New("h1: Write without Stream")
	}
	if w.err != nil || len(p) == 0 {
		return 0, w.err
	}
	w.bw.WriteString(strconv.FormatInt(int64(len(p)), 16) + "\r\n")
	w.bw.Write(p)
	_, w.err = w.bw.WriteString("\r\n")
	return len(p), w.err
}

// Flush sends what is buffered.
func (w *ResponseWriter) Flush() error {
	if w.err == nil {
		w.err = w.bw.Flush()
	}
	return w.err
}

// end finishes the answer; the connection is closed after it.
func (w *ResponseWriter) end() {
	if w.state == 2 && w.err == nil {
		_, _ = w.bw.WriteString("0\r\n\r\n")
	}
	_ = w.Flush()
}

// refuse answers a request that broke the framing rules and gives up the
// connection.
func (w *ResponseWriter) refuse() {
	_ = w.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = w.conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"))
}
