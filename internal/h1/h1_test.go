package h1

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// raw sends bytes to a server running handler and returns what comes back.
func startServer(t *testing.T, h func(w *ResponseWriter, r *Request)) (*Server, func(ctx context.Context) (net.Conn, error)) {
	t.Helper()
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Handler: h, HeaderTimeout: time.Second, BodyTimeout: time.Second, MaxBody: 1 << 10}
	go s.Serve(ln)
	t.Cleanup(s.Close)
	return s, func(ctx context.Context) (net.Conn, error) { return net.Dial("unix", ln.Addr().String()) }
}

func echo(w *ResponseWriter, r *Request) {
	if r.BodyErr != nil {
		w.Send(400, []byte("bodyerr"))
		return
	}
	w.Header().Set("X-Path", r.Path)
	w.Send(200, r.Body)
}

func rawExchange(t *testing.T, dial func(context.Context) (net.Conn, error), in string) string {
	t.Helper()
	c, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte(in))
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestServerRefusesBadFraming(t *testing.T) {
	_, dial := startServer(t, echo)
	ok := "POST /a HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi"
	if got := rawExchange(t, dial, ok); !strings.HasPrefix(got, "HTTP/1.1 200 ") || !strings.HasSuffix(got, "hi") {
		t.Fatalf("good request: %q", got)
	}
	bad := map[string]string{
		"transfer-encoding": "POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"te and length":     "POST /a HTTP/1.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\nhi",
		"two lengths":       "POST /a HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
		"signed length":     "POST /a HTTP/1.1\r\nContent-Length: +2\r\n\r\nhi",
		"hex length":        "POST /a HTTP/1.1\r\nContent-Length: 0x2\r\n\r\nhi",
		"empty length":      "POST /a HTTP/1.1\r\nContent-Length:\r\n\r\n",
		"folded":            "POST /a HTTP/1.1\r\nX-A: 1\r\n  folded\r\nContent-Length: 0\r\n\r\n",
		"bare CR":           "POST /a HTTP/1.1\r\nX-A: a\rb\r\nContent-Length: 0\r\n\r\n",
		"bare LF":           "POST /a HTTP/1.1\nContent-Length: 0\n\n",
		"NUL":               "POST /a HTTP/1.1\r\nX-A: a\x00b\r\n\r\n",
		"space in target":   "POST /a b HTTP/1.1\r\n\r\n",
		"no slash":          "POST a HTTP/1.1\r\n\r\n",
		"http/2":            "POST /a HTTP/2.0\r\n\r\n",
		"space in name":     "POST /a HTTP/1.1\r\nX A: 1\r\n\r\n",
		"too many headers":  "GET /a HTTP/1.1\r\n" + strings.Repeat("X-A: 1\r\n", 65) + "\r\n",
		"head too big":      "GET /a HTTP/1.1\r\n" + strings.Repeat("X-A: "+strings.Repeat("a", 4000)+"\r\n", 17) + "\r\n",
		"line too long":     "GET /a HTTP/1.1\r\nX-A: " + strings.Repeat("a", 20000) + "\r\n\r\n",
	}
	for name, in := range bad {
		got := rawExchange(t, dial, in)
		if !strings.HasPrefix(got, "HTTP/1.1 400 ") || strings.Contains(got, "200 OK") {
			t.Errorf("%s: want a 400 and close, got %q", name, got)
		}
	}
	// A body over the limit reaches the handler as BodyErr, and a cut body too.
	if got := rawExchange(t, dial, "POST /a HTTP/1.1\r\nContent-Length: 5000\r\n\r\nx"); !strings.HasSuffix(got, "bodyerr") {
		t.Errorf("big body: %q", got)
	}
	if got := rawExchange(t, dial, "POST /a HTTP/1.1\r\nContent-Length: 10\r\n\r\nx"); !strings.HasSuffix(got, "bodyerr") {
		t.Errorf("short body: %q", got)
	}
}

func TestServerClosesAfterOneRequest(t *testing.T) {
	_, dial := startServer(t, echo)
	got := rawExchange(t, dial, "GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n")
	if strings.Count(got, "HTTP/1.1 ") != 1 || !strings.Contains(got, "Connection: close") {
		t.Fatalf("want one answer and close, got %q", got)
	}
}

func TestServerSlowBody(t *testing.T) {
	_, dial := startServer(t, echo)
	c, _ := dial(context.Background())
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write([]byte("POST /a HTTP/1.1\r\nContent-Length: 10\r\n\r\nx"))
	b, _ := io.ReadAll(c)
	if !strings.HasSuffix(string(b), "bodyerr") {
		t.Fatalf("slow body: %q", b)
	}
}

func TestClientAgainstNetHTTP(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("0123456789", 1000) // over 2 KiB without a length: chunked
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/chunked":
			_, _ = io.WriteString(w, big)
		case "/flush":
			_, _ = io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "b")
		case "/echo":
			w.Header().Set("Content-Length", "1")
			_, _ = w.Write([]byte(r.Header.Get("Connection") + r.Header.Get("X-A") + string(b))[:1])
		case "/empty":
			w.WriteHeader(204)
		case "/state/a/b":
			_, _ = io.WriteString(w, r.RequestURI)
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(ln)
	defer srv.Close()
	c := &Client{Dial: func(ctx context.Context) (net.Conn, error) { return net.Dial("unix", ln.Addr().String()) }}
	ctx := context.Background()

	r, err := c.Do(ctx, "GET", "/chunked", nil, nil, 1<<20)
	if err != nil || string(r.Body) != big {
		t.Fatalf("chunked: %v len=%d", err, len(r.Body))
	}
	if _, err = c.Do(ctx, "GET", "/chunked", nil, nil, 100); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("chunked over the limit: %v", err)
	}
	if r, err = c.Do(ctx, "GET", "/flush", nil, nil, 100); err != nil || string(r.Body) != "ab" {
		t.Fatalf("flushed: %v %q", err, r.Body)
	}
	if r, err = c.Do(ctx, "POST", "/echo", [][2]string{{"X-A", "v"}}, []byte("body"), 100); err != nil || string(r.Body) != "c" {
		t.Fatalf("echo: %v %q", err, r.Body)
	}
	if r, err = c.Do(ctx, "GET", "/empty", nil, nil, 100); err != nil || r.Status != 204 || len(r.Body) != 0 {
		t.Fatalf("204: %v", err)
	}
	if r, err = c.Do(ctx, "GET", "/state/a%2Fb", nil, nil, 100); err != nil || string(r.Body) != "/state/a%2Fb" {
		t.Fatalf("escaped target: %v", err)
	}
}

// fake serves canned bytes and reports whether the client wrote its request.
func fake(t *testing.T, answer string) *Client {
	t.Helper()
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				for {
					l, err := br.ReadString('\n')
					if err != nil || l == "\r\n" {
						break
					}
				}
				_, _ = io.WriteString(c, answer)
				c.Close()
			}()
		}
	}()
	return &Client{Dial: func(ctx context.Context) (net.Conn, error) { return net.Dial("unix", ln.Addr().String()) }}
}

func TestClientRefusesBadAnswers(t *testing.T) {
	ok := "HTTP/1.1 200 OK\r\n"
	bad := map[string]string{
		"two lengths":        ok + "Content-Length: 1\r\nContent-Length: 1\r\n\r\nx",
		"length and chunked": ok + "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
		"gzip":               ok + "Transfer-Encoding: gzip, chunked\r\n\r\n",
		"short body":         ok + "Content-Length: 5\r\n\r\nx",
		"chunk cut":          ok + "Transfer-Encoding: chunked\r\n\r\n5\r\nab",
		"no last chunk":      ok + "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
		"bad chunk size":     ok + "Transfer-Encoding: chunked\r\n\r\nzz\r\nx\r\n0\r\n\r\n",
		"chunk extension":    ok + "Transfer-Encoding: chunked\r\n\r\n1;a=b\r\nx\r\n0\r\n\r\n",
		"trailer":            ok + "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX: y\r\n\r\n",
		"no chunk CRLF":      ok + "Transfer-Encoding: chunked\r\n\r\n1\r\nxx0\r\n\r\n",
		"interim":            "HTTP/1.1 100 Continue\r\n\r\n",
		"junk":               "garbage\r\n\r\n",
		"folded":             ok + "X: 1\r\n y\r\nContent-Length: 0\r\n\r\n",
		"nul":                ok + "X: \x00\r\nContent-Length: 0\r\n\r\n",
		"empty":              "",
	}
	for name, ans := range bad {
		if r, err := fake(t, ans).Do(context.Background(), "GET", "/x", nil, nil, 1000); err == nil {
			t.Errorf("%s: want an error, got status %d body %q", name, r.Status, r.Body)
		}
	}
	r, err := fake(t, ok+"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").Do(context.Background(), "GET", "/x", nil, nil, 1000)
	if err != nil || string(r.Body) != "abcde" {
		t.Fatalf("chunked: %v %v", err, r)
	}
}

func TestClientRefusesBadRequests(t *testing.T) {
	c := fake(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	ctx := context.Background()
	for _, target := range []string{"/a b", "/a\r\nX: y", "/a\nb", "/a\x00", "/a\tb", "a", "", "/é"} {
		if _, err := c.Do(ctx, "GET", target, nil, nil, 10); !errors.Is(err, ErrMalformed) {
			t.Errorf("target %q: %v", target, err)
		}
	}
	for _, v := range []string{"a\r\nX: y", "a\nb", "a\x00", "a\rb", "a\x7f"} {
		if _, err := c.Do(ctx, "GET", "/a", [][2]string{{"X-A", v}}, nil, 10); !errors.Is(err, ErrMalformed) {
			t.Errorf("value %q: %v", v, err)
		}
	}
	if _, err := c.Do(ctx, "GET", "/a", [][2]string{{"X A", "v"}}, nil, 10); !errors.Is(err, ErrMalformed) {
		t.Errorf("name with space: %v", err)
	}
	if _, err := c.Do(ctx, "GET /x", "/a", nil, nil, 10); !errors.Is(err, ErrMalformed) {
		t.Errorf("method with space: %v", err)
	}
}

func TestStreamAgainstNetHTTPClient(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Handler: func(w *ResponseWriter, r *Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Stream(200)
		_, _ = w.Write([]byte("one\n"))
		_, _ = w.Write(nil) // must not end the body
		_ = w.Flush()
		_, _ = w.Write([]byte("two\n"))
	}}
	go s.Serve(ln)
	defer s.Close()
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("unix", ln.Addr().String())
	}}}
	resp, err := hc.Post("http://x/a", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || string(b) != "one\ntwo\n" {
		t.Fatalf("%v %q", err, b)
	}
}

func TestContextCancelledWhenPeerCloses(t *testing.T) {
	got := make(chan error, 1)
	_, dial := startServer(t, func(w *ResponseWriter, r *Request) {
		select {
		case <-r.Context().Done():
			got <- nil
		case <-time.After(2 * time.Second):
			got <- errors.New("not cancelled")
		}
	})
	c, _ := dial(context.Background())
	_, _ = c.Write([]byte("GET /a HTTP/1.1\r\n\r\n"))
	time.Sleep(50 * time.Millisecond)
	c.Close()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

func TestServerHandlerPanic(t *testing.T) {
	_, dial := startServer(t, func(w *ResponseWriter, r *Request) { panic("boom") })
	if got := rawExchange(t, dial, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 500 ") {
		t.Fatalf("got %q", got)
	}
	// The server still answers.
	if got := rawExchange(t, dial, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 500 ") {
		t.Fatalf("second: %q", got)
	}
}

func TestServerBodyShortOfDeclared(t *testing.T) {
	_, dial := startServer(t, echo)
	got := rawExchange(t, dial, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 900\r\n\r\nabc")
	if !strings.Contains(got, "bodyerr") {
		t.Fatalf("got %q", got)
	}
}

func TestShutdownBeforeServeClosesListener(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Handler: echo}
	_ = s.Shutdown(context.Background())
	if err := s.Serve(ln); !errors.Is(err, ErrServerClosed) {
		t.Fatalf("Serve: %v", err)
	}
	if _, err := net.Dial("unix", ln.Addr().String()); err == nil {
		t.Fatal("listener still open")
	}
}

func TestClientStatusAfterWriteError(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		_, _ = c.Write([]byte("HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n"))
		c.Close() // unread body: the peer's write may fail
	}()
	c := &Client{Dial: func(ctx context.Context) (net.Conn, error) { return net.Dial("unix", ln.Addr().String()) }}
	resp, err := c.Do(context.Background(), MethodPost, "/x", nil, make([]byte, 4<<20), 1<<10)
	if err != nil || resp.Status != 409 {
		t.Fatalf("resp %v err %v", resp, err)
	}
}

func TestClientNoLengthIsError(t *testing.T) {
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\n\r\npartial"))
		c.Close()
	}()
	c := &Client{Dial: func(ctx context.Context) (net.Conn, error) { return net.Dial("unix", ln.Addr().String()) }}
	if _, err := c.Do(context.Background(), MethodGet, "/x", nil, nil, 1<<10); err == nil {
		t.Fatal("want error")
	}
}
