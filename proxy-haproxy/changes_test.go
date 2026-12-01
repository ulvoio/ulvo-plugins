//go:build linux

package proxyhaproxy_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-1, fix round, M4: a change of the table never opens a path. A
// guarded host with a refused path (the peer, 127.0.0.1, is denied) and 600
// other routes (so that an apply takes tens of milliseconds); four visitors ask
// for the refused paths without pause while the table is changed back and
// forth, a few hundred times, over the runtime socket. Every answer must be
// 403, and the protected backends must never be reached. The old order of the
// map commits (per-id records first, routing maps last) opened the path for a
// moment when a sub-rule left, and when a rule changed its match kind.

func listenCounting(t *testing.T, count *atomic.Int64, body string) []sdk.ProxyBackend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if count != nil {
			count.Add(1)
		}
		_, _ = io.WriteString(w, body)
	}))
	return []sdk.ProxyBackend{{Addr: ln.Addr().String(), Weight: 1}}
}

func deny(r sdk.ProxyRoute) sdk.ProxyRoute {
	r.Deny = []string{"127.0.0.0/8", "::1/128"}
	return r
}

func TestTableChangesNeverOpenAPath(t *testing.T) {
	r := newRig(t, 16384)
	core, ctx := r.core, r.ctx
	var leaks atomic.Int64
	open := listenCounting(t, nil, "open")
	prot := listenCounting(t, &leaks, "PROTECTED")
	fill := func() []sdk.ProxyRoute {
		var out []sdk.ProxyRoute
		for i := 0; i < 600; i++ {
			out = append(out, sdk.ProxyRoute{ID: fmt.Sprintf("f%03d", i), Host: "a.test", Path: fmt.Sprintf("/f/%03d", i), Backends: open})
		}
		return out
	}
	root := sdk.ProxyRoute{ID: "root", Host: "a.test", Path: "/", Backends: open}
	rt := func(id, path string, exact bool) sdk.ProxyRoute {
		return deny(sdk.ProxyRoute{ID: id, Host: "a.test", Path: path, Exact: exact, Backends: prot})
	}
	type pair struct {
		name  string
		a, b  []sdk.ProxyRoute
		paths []string
	}
	pairs := []pair{
		{"a sub-rule under a refused parent leaves",
			[]sdk.ProxyRoute{root, rt("adm", "/admin", false), rt("sub", "/admin/sub", false)},
			[]sdk.ProxyRoute{root, rt("adm", "/admin", false)},
			[]string{"/admin/sub/x", "/admin/sub", "/admin/x", "/admin"}},
		{"a refused rule changes from prefix to exact and back",
			[]sdk.ProxyRoute{root, rt("adm-prefix", "/admin", false)},
			[]sdk.ProxyRoute{root, rt("adm-exact", "/admin", true)},
			[]string{"/admin"}},
		{"a refused exact rule gains a longer refused prefix beside it",
			[]sdk.ProxyRoute{root, rt("adm-exact", "/admin", true), rt("pub", "/admin/pub", false)},
			[]sdk.ProxyRoute{root, rt("adm-prefix", "/admin", false)},
			[]string{"/admin", "/admin/pub/x"}},
		{"a refused rule moves to another id with the same path",
			[]sdk.ProxyRoute{root, rt("adm-1", "/admin", false)},
			[]sdk.ProxyRoute{root, rt("adm-2", "/admin", false)},
			[]string{"/admin", "/admin/x"}},
	}
	table := sdk.ProxyTable{DaemonBackend: open[0].Addr,
		Limits: sdk.ProxyLimits{HeaderBytes: 16384, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120, BodyIdleTimeoutSeconds: 60,
			DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts: []sdk.ProxyHost{{Host: "a.test", TLS: "off", Guarded: true}}}
	gen := 0
	apply := func(rs []sdk.ProxyRoute) {
		t.Helper()
		gen++
		table.Generation = uint64(gen)
		table.Routes = append(append([]sdk.ProxyRoute{}, rs...), fill()...)
		ap, err := core.ProxyApply(ctx, table)
		if err != nil || len(ap.Refused) != 0 {
			t.Fatalf("apply %d: %v %+v\n%s", gen, err, ap.Refused, r.logs.String())
		}
	}
	apply(pairs[0].a)
	time.Sleep(300 * time.Millisecond)

	var (
		mu      sync.Mutex
		bad     = map[string]int{}
		asked   atomic.Int64
		current atomic.Value // []string
		stop    = make(chan struct{})
		wg      sync.WaitGroup
	)
	current.Store([]string(nil))
	client := func() *http.Client {
		return &http.Client{
			Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", core.HTTPAddr())
			}, MaxIdleConnsPerHost: 2},
			Timeout: 10 * time.Second,
		}
	}
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			c := client()
			defer c.CloseIdleConnections()
			for i := w; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				paths := current.Load().([]string)
				if len(paths) == 0 { // between two pairs of tables: nothing is asked
					time.Sleep(time.Millisecond)
					continue
				}
				p := paths[i%len(paths)]
				req, _ := http.NewRequest("GET", "http://a.test"+p, nil)
				resp, err := c.Do(req)
				asked.Add(1)
				if err != nil {
					mu.Lock()
					bad["error: "+err.Error()]++
					mu.Unlock()
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 403 {
					mu.Lock()
					bad[fmt.Sprintf("%s: %d %.12s", p, resp.StatusCode, strings.TrimSpace(string(body)))]++
					mu.Unlock()
				}
			}
		}(w)
	}
	changes := 0
	started := time.Now()
	for _, pr := range pairs {
		// the paths of a pair are refused by both of its tables, so they are
		// asked only between the first apply of the pair and the next pair
		current.Store([]string(nil))
		apply(pr.a)
		time.Sleep(200 * time.Millisecond)
		current.Store(pr.paths)
		for i := 0; i < 40; i++ {
			apply(pr.b)
			apply(pr.a)
			changes += 2
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("%d table changes in %s under %d requests; %d reached a protected backend", changes, time.Since(started).Round(time.Second), asked.Load(), leaks.Load())
	if len(bad) > 0 || leaks.Load() > 0 {
		t.Errorf("a refused path was not refused (%d protected backend hits): %v", leaks.Load(), bad)
	}
	if n := strings.Count(r.logs.String(), "how=reload"); n != 0 {
		t.Errorf("%d reloads: the changes must be made over the runtime socket", n)
	}
	if changes < 300 {
		t.Errorf("only %d changes", changes)
	}
}

// S6 (rule F25): a route that leaves while a request is in flight on it makes
// no reload; the request ends as if nothing had happened, the route may come
// back at once, and the backend that waited is deleted once nothing runs on it.
func TestRouteLeavesWithARequestInFlight(t *testing.T) {
	r := newRig(t, 16384)
	core, ctx := r.core, r.ctx
	slowLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { slowLn.Close() })
	started := make(chan struct{}, 4)
	go http.Serve(slowLn, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		started <- struct{}{}
		time.Sleep(3 * time.Second)
		_, _ = io.WriteString(w, "slow done")
	}))
	slow := []sdk.ProxyBackend{{Addr: slowLn.Addr().String(), Weight: 1}}
	root := sdk.ProxyRoute{ID: "root", Host: "a.test", Path: "/", Backends: r.be}
	for _, kind := range []struct {
		name  string
		after func(rs sdk.ProxyRoute) []sdk.ProxyRoute
	}{
		{"the route is removed", func(sdk.ProxyRoute) []sdk.ProxyRoute { return []sdk.ProxyRoute{root} }},
		{"the route changes its match kind", func(sdk.ProxyRoute) []sdk.ProxyRoute {
			return []sdk.ProxyRoute{root, {ID: "slow-exact", Host: "a.test", Path: "/slow", Exact: true, Backends: slow}}
		}},
	} {
		t.Run(kind.name, func(t *testing.T) {
			gen := uint64(time.Now().UnixNano())
			table := r.table
			table.Routes = []sdk.ProxyRoute{root, {ID: "slow", Host: "a.test", Path: "/slow", Backends: slow}}
			table.Generation = gen
			if _, err := core.ProxyApply(ctx, table); err != nil {
				t.Fatal(err)
			}
			reloadsBefore := strings.Count(r.logs.String(), "how=reload")
			type result struct {
				status int
				body   string
				err    error
			}
			done := make(chan result, 1)
			go func() {
				req, _ := http.NewRequest("GET", "http://"+core.HTTPAddr()+"/slow/x", nil)
				req.Host = "a.test"
				resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
				if err != nil {
					done <- result{err: err}
					return
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				done <- result{status: resp.StatusCode, body: string(b)}
			}()
			select {
			case <-started:
			case <-time.After(10 * time.Second):
				t.Fatal("the slow request never reached its backend")
			}
			table.Routes, table.Generation = kind.after(table.Routes[1]), gen+1
			if _, err := core.ProxyApply(ctx, table); err != nil {
				t.Fatalf("apply while a request is in flight: %v\n%s", err, r.logs.String())
			}
			if n := strings.Count(r.logs.String(), "how=reload"); n != reloadsBefore {
				t.Errorf("a route that left with a request in flight caused a reload:\n%s", r.logs.String())
			}
			res := <-done
			if res.err != nil || res.status != 200 || res.body != "slow done" {
				t.Errorf("the request in flight ended with %d %q (%v), want 200 \"slow done\"", res.status, res.body, res.err)
			}
			// the route is back and the next table is applied without a reload too
			table.Routes, table.Generation = []sdk.ProxyRoute{root, {ID: "slow", Host: "a.test", Path: "/slow", Backends: slow}}, gen+2
			if _, err := core.ProxyApply(ctx, table); err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(r.logs.String(), "how=reload"); n != reloadsBefore {
				t.Errorf("a reload after the route came back:\n%s", r.logs.String())
			}
		})
	}
}
