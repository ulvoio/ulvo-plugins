//go:build linux

package proxynginx_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// Round 15f-2, drill fix, finding 4: the rate table of nginx under a flood of
// distinct clients on a rate of 10 a minute: what the status names before,
// during and after, and how many counters rate_m holds.

func zoneStats(t *testing.T, work string) map[string]struct{ Items, Capacity, Free int } {
	t.Helper()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", filepath.Join(work, "ctl.sock"))
		}}}
	resp, err := cl.Get("http://ctl/zones")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var z map[string]struct{ Items, Capacity, Free int }
	if err := json.Unmarshal(b, &z); err != nil {
		t.Fatalf("zones: %v: %s", err, b)
	}
	return z
}

func TestLocalRateTableCapacityAndStatus(t *testing.T) {
	if testing.Short() || os.Getenv("PODOS_ZONECAP") == "" {
		t.Skip("PODOS_ZONECAP is not set (a measurement: 150,000 requests)")
	}
	tg := target(t)
	core := sdktest.NewCore(t, sdktest.Options{Manifest: tg.Manifest})
	t.Cleanup(tg.Start(t, core.Dir()))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := core.WaitHello(ctx); err != nil {
		t.Fatal(err)
	}
	pluginsMu.Lock()
	work := plugins[core.Dir()].work
	pluginsMu.Unlock()
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "a") }))
	t.Cleanup(be.Close)
	addr := strings.TrimPrefix(be.URL, "http://")
	rt := func(id, path string) sdk.ProxyRoute {
		return sdk.ProxyRoute{ID: id, Host: "l.test", Path: path, Backends: []sdk.ProxyBackend{{Addr: addr, Weight: 1}},
			MaxBodyBytes: 32 << 20, ResponseTimeoutSeconds: 30, AllowPlainHTTP: true, SecurityHeaders: sdk.HeadersDefault}
	}
	r := rt("r-rate", "/rate")
	r.Rate = &sdk.ProxyRate{ID: "r-00000000000000aa", Requests: 10, PerSeconds: 60}
	tbl := sdk.ProxyTable{DaemonBackend: addr,
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts:  []sdk.ProxyHost{{Host: "l.test", TLS: "off", Guarded: true}},
		Routes: []sdk.ProxyRoute{rt("r-root", "/"), r}, Policy: sdk.ProxyPolicy{AllowedSources: []string{}},
		StripHeaders: []string{"forwarded", "x-forwarded-for", "x-real-ip"}}
	actx, acancel := context.WithTimeout(context.Background(), sdk.ApplyDeadline+5*time.Second)
	defer acancel()
	if _, err := core.ProxyApply(actx, tbl); err != nil {
		t.Fatal(err)
	}
	status := func(when string) {
		sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer scancel()
		st, err := core.ProxyStatus(sctx)
		if err != nil {
			t.Fatal(err)
		}
		z := zoneStats(t, work)["rate_m"]
		t.Logf("%-7s zones_full=%v evictions=%d rate_m: items=%d capacity=%d free=%d", when, st.ZonesFull, st.Evictions, z.Items, z.Capacity, z.Free)
	}
	status("before")
	const clients = 150000
	var next, ok atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < 24; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= clients {
					return
				}
				d := net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("127.%d.%d.%d", 10+i/62500, i/250%250, 1+i%250))}}
				c, err := d.Dial("tcp4", core.HTTPAddr())
				if err != nil {
					continue
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				fmt.Fprintf(c, "GET /rate HTTP/1.1\r\nHost: l.test\r\nConnection: close\r\n\r\n")
				if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
					if resp.StatusCode == 200 {
						ok.Add(1)
					}
					resp.Body.Close()
				}
				c.Close()
			}
		}()
	}
	fin := make(chan struct{})
	go func() { wg.Wait(); close(fin) }()
	for done := false; !done; {
		select {
		case <-fin:
			done = true
		case <-time.After(2 * time.Second):
			status("during")
		}
	}
	t.Logf("answered 200: %d of %d", ok.Load(), clients)
	status("after")
	status("again")
	if os.Getenv("PODOS_ZONECAP") == "long" {
		time.Sleep(135 * time.Second) // rate_m entries expire after 120 s
		status("expired")
		status("expired2")
		for i := 0; i < 200; i++ { // new clients touch the table: expired entries go
			d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("127.9.0.%d", 1+i))}}
			if c, err := d.Dial("tcp4", core.HTTPAddr()); err == nil {
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				fmt.Fprintf(c, "GET /rate HTTP/1.1\r\nHost: l.test\r\nConnection: close\r\n\r\n")
				_, _ = io.Copy(io.Discard, c)
				c.Close()
			}
		}
		status("touched")
		status("touched2")
	}
}
