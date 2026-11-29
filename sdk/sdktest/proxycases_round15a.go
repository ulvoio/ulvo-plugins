package sdktest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// N6, third dial: a refused connect, then a replica that took the request and
// died, then a third replica. Nothing may be delivered to the third after the
// second took the request. A route rotates its first replica at every request,
// so three requests start once at each replica whatever the rotation's origin:
//
//	[refuses, dying, third]: the dying one gets it, the visitor 502, the third nothing
//	[dying, third, refuses]: the dying one gets it, the visitor 502, the third nothing
//	[third, refuses, dying]: the third answers 200
func caseThirdDialNotDelivered(t *testing.T, f *pfx) {
	d := newDying(t)
	thirdDial(t, f, d.addr, func() int { return int(d.n.Load()) })
}

// The same where the second replica reads the whole body and closes the
// connection cleanly without answering.
func caseThirdDialNotDeliveredClose(t *testing.T, f *pfx) {
	var n atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				cl := 0
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(line, "POST ") {
						n.Add(1)
					}
					if v, ok := strings.CutPrefix(strings.ToLower(line), "content-length:"); ok {
						cl, _ = strconv.Atoi(strings.TrimSpace(v))
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = io.CopyN(io.Discard, br, int64(cl))
			}()
		}
	}()
	thirdDial(t, f, ln.Addr().String(), func() int { return int(n.Load()) })
}

func thirdDial(t *testing.T, f *pfx, midAddr string, midCount func() int) {
	refuses := newBackend(t, "refuses", nil)
	_ = refuses.ln.Close()
	third := newBackend(t, "third", nil)
	r := rt("r-n6c", "app.example.com", "/", third)
	r.Backends = []sdk.ProxyBackend{{Addr: refuses.addr, Weight: 1}, {Addr: midAddr, Weight: 1}, {Addr: third.addr, Weight: 1}}
	f.apply(f.table(nil, r))
	body := strings.Repeat("a", 3000)
	ok, bad := 0, 0
	for i := 0; i < 3; i++ {
		payload := fmt.Sprintf("POST /up HTTP/1.1\r\nHost: app.example.com\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		st, _ := f.raw(false, "", payload)
		t.Logf("request %d: status %d, third %d, middle %d", i, st, third.count(), midCount())
		switch st {
		case 200:
			ok++
		case 502:
			bad++
		default:
			t.Errorf("request %d: status %d, want 200 (the third replica was first) or 502", i, st)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if ok != 1 || bad != 2 {
		t.Errorf("three requests: want one 200 and two 502, got %d and %d", ok, bad)
	}
	if n := third.count(); n != 1 {
		t.Errorf("the third replica got %d requests, want exactly 1 (its own turn): a request a replica took must never go on to another", n)
	}
	if n := midCount(); n != 2 {
		t.Errorf("the middle replica got %d requests, want 2", n)
	}
}

// An upgraded connection that is silent for longer than the route's response
// timeout stays open: that timeout is for the response's headers, and an idle
// WebSocket has them already.
func caseIdleWebSocketOutlivesTimeout(t *testing.T, f *pfx) {
	svc := newBackend(t, "svc", nil)
	r := rt("r-ws", "app.example.com", "/ws", svc)
	r.ResponseTimeoutSeconds = 2
	f.apply(f.table([]sdk.ProxyHost{f.tlsHost("app.example.com", false, false)}, r))
	var cs []func() error
	for _, tls := range []bool{false, true} {
		c, br := f.openWS(tls, "app.example.com", "/ws")
		if err := echo(c, br, "first"); err != nil {
			t.Fatalf("websocket (tls=%v) does not carry data: %v", tls, err)
		}
		tls := tls
		cs = append(cs, func() error {
			if err := echo(c, br, "late"); err != nil {
				return fmt.Errorf("(tls=%v) silent for 7 s with a route timeout of 2 s: %w", tls, err)
			}
			return nil
		})
	}
	time.Sleep(7 * time.Second)
	for _, check := range cs {
		if err := check(); err != nil {
			t.Errorf("an idle websocket was cut: %v", err)
		}
	}
}

// A route with no replica answers 503, and a request that is too large 413;
// both leave a request line with the route's id and that status.
func caseRefusedRequestsHaveLines(t *testing.T, f *pfx) {
	none := rt("r-none", "none.example.com", "/")
	small := rt("r-small", "small.example.com", "/", newBackend(t, "small", nil))
	small.MaxBodyBytes = 1024
	f.apply(f.table(nil, none, small))
	if a := f.get("http", "none.example.com", "/x", nil); a.StatusCode != 503 {
		t.Fatalf("a route with no replica: want 503, got %d", a.StatusCode)
	}
	if st, _ := f.raw(false, "", "POST /u HTTP/1.1\r\nHost: small.example.com\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n"+strings.Repeat("x", 5000)); st != 413 {
		t.Fatalf("a body over the limit: want 413, got %d", st)
	}
	for id, want := range map[string]int{"r-none": 503, "r-small": 413} {
		id, want := id, want
		waitUntil(t, 10*time.Second, "a request line of "+id+" with status "+fmt.Sprint(want), func() bool {
			for _, l := range f.core.ProxyLines(id) {
				if l.InFlight == nil && l.Status == want {
					return true
				}
			}
			return false
		})
	}
}
