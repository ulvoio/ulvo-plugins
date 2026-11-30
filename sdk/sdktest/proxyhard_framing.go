package sdktest

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// hardTEandCLFramedOnce replaces transfer_encoding_with_content_length_refused
// for a proxy that follows RFC 9112 6.3 instead of refusing (it lists the
// refusing case in Skip). Transfer-Encoding wins: the backend must get
// exactly one Transfer-Encoding header and no Content-Length, and the proxy
// must close the client connection after the answer.
func hardTEandCLFramedOnce(t *testing.T, f *pfx) {
	f.limits.HeaderTimeoutSeconds = 2
	var mu sync.Mutex
	var heads [][]string
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				var head []string
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
					head = append(head, strings.ToLower(strings.TrimSpace(line)))
				}
				mu.Lock()
				heads = append(heads, head)
				mu.Unlock()
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}()
		}
	}()
	b := &backend{name: "raw", addr: ln.Addr().String()}
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, rt("r-framed", "app.example.com", "/", b)))

	payload := "POST /x HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
	for _, useTLS := range []bool{false, true} {
		mu.Lock()
		before := len(heads)
		mu.Unlock()
		c, err := f.dialRaw(useTLS, "app.example.com")
		if err != nil {
			t.Fatalf("tls=%v: %v", useTLS, err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(c, payload)
		br := bufio.NewReader(c)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			c.Close()
			t.Errorf("tls=%v: no answer: %v", useTLS, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if _, err := br.ReadByte(); err != io.EOF {
			t.Errorf("tls=%v: the client connection must be closed after the answer, got %v", useTLS, err)
		}
		c.Close()
		mu.Lock()
		got := append([][]string(nil), heads[min(before, len(heads)):]...)
		mu.Unlock()
		if len(got) != 1 {
			t.Errorf("tls=%v: the backend must get exactly one request, got %d", useTLS, len(got))
			continue
		}
		te, cl := 0, 0
		for _, l := range got[0] {
			switch {
			case strings.HasPrefix(l, "transfer-encoding:"):
				te++
			case strings.HasPrefix(l, "content-length:"):
				cl++
			}
		}
		if te != 1 || cl != 0 {
			t.Errorf("tls=%v: the backend must get one Transfer-Encoding and no Content-Length, got %d and %d", useTLS, te, cl)
		}
	}
}
