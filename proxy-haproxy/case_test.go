//go:build linux

package proxyhaproxy_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-3, piece A: every request of the vectors group rules3_case goes
// through the real HAProxy (the whole plugin, as in the conformance suite) and
// is compared on status, route, backend and reason. The hosts are sent as plain
// HTTP (tls off): the check is the same on port 80 and port 443, and this
// runner needs no certificates.
func TestCaseVectors(t *testing.T) {
	data, err := os.ReadFile("../sdk/sdktest/testdata/rules15f.json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := pathrule.LoadVectors(data)
	if err != nil {
		t.Fatal(err)
	}
	byTable := map[string][]pathrule.VectorRequest{}
	for _, q := range v.Requests {
		if q.Group == "rules3_case" {
			byTable[q.Table] = append(byTable[q.Table], q)
		}
	}
	if len(byTable) == 0 {
		t.Fatal("no requests of rules3_case")
	}
	total := 0
	for name, reqs := range byTable {
		t.Run(name, func(t *testing.T) {
			g := newLRig(t)
			backends := map[string]string{}
			addr := func(letter string) string {
				if a, ok := backends[letter]; ok {
					return a
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, letter) }))
				t.Cleanup(srv.Close)
				backends[letter] = strings.TrimPrefix(srv.URL, "http://")
				return backends[letter]
			}
			vt := v.Tables[name]
			tbl := g.table(nil)
			tbl.Hosts = nil
			for _, h := range vt.Hosts {
				tbl.Hosts = append(tbl.Hosts, sdk.ProxyHost{Host: h.Host, TLS: "off", Guarded: h.Guarded})
			}
			for _, vr := range vt.Routes {
				p := vr.Path
				if p == "" {
					p = "/"
				}
				r := route(vr.ID, p, "")
				r.Host = vr.Host
				r.Backends = []sdk.ProxyBackend{}
				if vr.Backend != "" {
					r.Backends = []sdk.ProxyBackend{{Addr: addr(vr.Backend), Weight: 1}}
				}
				r.Exact, r.Allow, r.AllowSet, r.Deny, r.Guards = vr.Exact, vr.Allow, vr.AllowSet, vr.Deny, vr.Guards
				tbl.Routes = append(tbl.Routes, r)
			}
			if out := g.apply(tbl); len(out.Refused) > 0 {
				t.Fatalf("refused: %+v", out.Refused)
			}
			for _, q := range reqs {
				if q.Peer != "127.0.0.1" || q.Method != "GET" || q.BodyBytes != 0 {
					t.Errorf("%s: a request this runner cannot send (peer %s)", q.Name, q.Peer)
					continue
				}
				total++
				before := len(g.core.ProxyLines(""))
				status, body := rawGet(t, g.core.HTTPAddr(), q.Host, q.Raw)
				var line sdk.ProxyLine
				w := q.Want
				// a request no route took (400 with no route matched) has no line of a route
				if w.Route != "" {
					waitFor(t, 5*time.Second, q.Name+": the access line", func() bool {
						ls := g.core.ProxyLines("")
						if len(ls) > before {
							line = ls[len(ls)-1]
							return true
						}
						return false
					})
				}
				// (the reason of a request with no route is only in the counters: not compared)
				if status != w.Status || line.ID != w.Route || (w.Route != "" && line.Reason != w.Reason) || (w.Backend != "" && body != w.Backend) || (w.Backend == "" && status == 200) {
					t.Errorf("%s %s: status %d route %q reason %q body %q; want status %d route %q reason %q backend %q",
						q.Name, q.Raw, status, line.ID, line.Reason, head(body, 20), w.Status, w.Route, w.Reason, w.Backend)
				}
			}
		})
	}
	t.Logf("%d requests of rules3_case ran against the real HAProxy", total)
}

// rawGet sends the request target as it is written (no client cleaning).
func rawGet(t *testing.T, addr, host, raw string) (int, string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", raw, host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
