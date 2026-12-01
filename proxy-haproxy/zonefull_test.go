//go:build linux

package proxyhaproxy_test

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-2, drill fix, finding 4: a flood of distinct clients on a route
// with a rate of 10 a minute fills st_rate_m (24,576 entries). The status call
// must name `rate` for a table that was full at any time since the previous
// call (13.13), also after the entries have expired.

// flood sends one request from each of n distinct IPv4 peers (127.<base>.x.y)
// with a few workers; it returns the number of answers by status.
func (g *lrig) flood(base, n int, path string) map[int]int {
	g.t.Helper()
	var next atomic.Int64
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for w := 0; w < 24; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				code := 0
				d := net.Dialer{Timeout: 10 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(fmt.Sprintf("127.%d.%d.%d", base, i/250, 1+i%250))}}
				if c, err := d.Dial("tcp4", g.core.HTTPAddr()); err == nil {
					_ = c.SetDeadline(time.Now().Add(10 * time.Second))
					fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: l.test\r\nConnection: close\r\n\r\n", path)
					if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err == nil {
						code = resp.StatusCode
						resp.Body.Close()
					}
					c.Close()
				}
				mu.Lock()
				codes[code]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return codes
}

func floodedRig(t *testing.T) *lrig {
	g := newLRig(t)
	addr, _ := backendOK(t, "a", nil)
	r := route("r-rate", "/rate", addr)
	r.Rate = &sdk.ProxyRate{ID: "r-00000000000000aa", Requests: 10, PerSeconds: 60}
	g.apply(g.table(nil, route("r-root", "/", addr), r))
	if st := g.status(); len(st.ZonesFull) != 0 || st.Evictions != 0 {
		t.Fatalf("before the flood zones_full is %v, evictions %d", st.ZonesFull, st.Evictions)
	}
	return g
}

const floodClients = 60000 // over the 24,576 entries of st_rate_m

// The table is full while the flood runs and for up to 120 s after it: the
// status names rate, and every request still answers 200 (the oldest entry is
// purged for a new one).
func TestLocalRateTableFullIsReported(t *testing.T) {
	if testing.Short() {
		t.Skip("sends 60,000 requests")
	}
	g := floodedRig(t)
	codes := g.flood(30, floodClients, "/rate")
	if codes[200] != floodClients {
		t.Errorf("answers %v, want %d times 200", codes, floodClients)
	}
	st := g.status()
	t.Logf("after the flood: zones_full=%v evictions=%d; st_rate_m: %s", st.ZonesFull, st.Evictions,
		strings.TrimSpace(strings.SplitN(g.runtime("show table"), "\n", 6)[1]))
	if !contains(st.ZonesFull, "rate") {
		t.Errorf("after %d distinct clients on a rate of 10 a minute zones_full is %v, want it to name rate", floodClients, st.ZonesFull)
	}
}

// A flood that is over, with its entries expired, is still named by the first
// status call after it, and by no further one (13.13: "at any time since the
// previous status call"). Takes 2.5 minutes: PODOS_LONG=1.
func TestLocalRateTableFullIsRememberedAfterExpiry(t *testing.T) {
	if os.Getenv("PODOS_LONG") == "" {
		t.Skip("PODOS_LONG is not set (takes 2.5 minutes)")
	}
	g := floodedRig(t)
	g.flood(31, floodClients, "/rate")
	time.Sleep(135 * time.Second) // st_rate_m expires entries after 120 s
	if u := g.runtime("show table"); !strings.Contains(u, "st_rate_m, type: string, size:24576, used:0") {
		t.Fatalf("the entries have not expired: %q", u)
	}
	if st := g.status(); !contains(st.ZonesFull, "rate") {
		t.Errorf("the first call after the flood: zones_full is %v, want it to name rate", st.ZonesFull)
	}
	if st := g.status(); len(st.ZonesFull) != 0 {
		t.Errorf("the second call: zones_full is %v, want none", st.ZonesFull)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
