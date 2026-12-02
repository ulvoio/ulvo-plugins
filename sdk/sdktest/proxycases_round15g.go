package sdktest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// The case of round 15g (PROTOCOL.md 13.5, "weights"): a plugin that declares
// the feature "weights" splits the requests of a route by the weights of its
// backends. A plugin that does not declare it skips the case, with the reason
// printed.

// RunProxyWeights runs the group "weights" alone.
func RunProxyWeights(t *testing.T, tg ProxyTarget) {
	t.Helper()
	runProxyCases(t, tg, proxyWeightsCases)
}

// ProxyWeightsCases lists the names of the cases of the group "weights".
func ProxyWeightsCases() []string { return caseNames(proxyWeightsCases) }

var proxyWeightsCases = []pcase{
	{"weights_split_and_change", caseWeightsSplit},
}

const (
	weightsHost     = "weights.example.test"
	weightsRequests = 400
	weightsSlackPct = 4.0
)

func weightsTable(wa, wb int) ruleTable {
	return func(f *pfx, bk *ruleBackends) sdk.ProxyTable {
		r := bk.route("r-w", weightsHost, "", "a")
		r.Backends = []sdk.ProxyBackend{{Addr: bk.get("a").addr, Weight: wa}, {Addr: bk.get("b").addr, Weight: wb}}
		return f.table(nil, r)
	}
}

// keepAlive is one client connection that sends requests one after the other.
type keepAlive struct {
	f    *pfx
	conn net.Conn
	rd   *bufio.Reader
}

// get sends one request and returns the body (the backend's letter). It dials
// again when the proxy has closed the connection between two requests.
func (k *keepAlive) get(path string) (string, error) {
	for try := 0; try < 2; try++ {
		if k.conn == nil {
			c, err := k.f.dialRaw(false, "")
			if err != nil {
				return "", err
			}
			k.conn, k.rd = c, bufio.NewReader(c)
		}
		_ = k.conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := fmt.Fprintf(k.conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, weightsHost); err == nil {
			resp, err := http.ReadResponse(k.rd, nil)
			if err == nil {
				b, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err == nil && resp.StatusCode == 200 {
					if resp.Close {
						k.close()
					}
					return string(b), nil
				}
			}
		}
		k.close() // a closed idle connection: once more on a new one
	}
	return "", fmt.Errorf("no answer on a kept connection")
}

func (k *keepAlive) close() {
	if k.conn != nil {
		_ = k.conn.Close()
		k.conn, k.rd = nil, nil
	}
}

// caseWeightsSplit: weights 1 and 3 split 400 requests as 25% and 75% (within
// 4 points), on new connections and on one kept connection; the table with 3
// and 1 turns the split around with the next 400; a request that is in flight
// when the table changes is answered, not cut.
func caseWeightsSplit(t *testing.T, f *pfx) {
	r := newR2(t, f, sdk.FeatureWeights)
	share := func(what string, wantA float64, one func() string) {
		t.Helper()
		n := map[string]int{}
		for i := 0; i < weightsRequests; i++ {
			n[one()]++
		}
		a := 100 * float64(n["a"]) / weightsRequests
		b := 100 * float64(n["b"]) / weightsRequests
		t.Logf("%s: a %.1f%%, b %.1f%% (%v)", what, a, b, n)
		if n["a"]+n["b"] != weightsRequests {
			t.Errorf("%s: %d of %d requests were answered by a or b", what, n["a"]+n["b"], weightsRequests)
		}
		if d := a - wantA; d > weightsSlackPct || d < -weightsSlackPct {
			t.Errorf("%s: backend a took %.1f%%, want %.0f%% within %.0f points", what, a, wantA, weightsSlackPct)
		}
	}
	fresh := func() string { return r.get("http", weightsHost, "/", "").body }
	kept := &keepAlive{f: f}
	defer kept.close()
	keptGet := func() string {
		b, err := kept.get("/")
		if err != nil {
			t.Fatalf("kept connection: %v", err)
		}
		return b
	}

	r.apply(r.table(weightsTable(1, 3)))
	share("1:3, new connections", 25, fresh)
	share("1:3, one kept connection", 25, keptGet)

	// a slow request is on its way while the weights flip
	r.bk.get("a")
	type result struct {
		status int
		body   string
		err    error
	}
	slow := make(chan result, 1)
	go func() {
		c, err := f.dialRaw(false, "")
		if err != nil {
			slow <- result{err: err}
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nX-Delay-Ms: 3000\r\nConnection: close\r\n\r\n", weightsHost)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			slow <- result{err: err}
			return
		}
		b, err := io.ReadAll(resp.Body)
		slow <- result{resp.StatusCode, string(b), err}
	}()
	time.Sleep(500 * time.Millisecond)

	r.apply(r.table(weightsTable(3, 1)))
	share("3:1, new connections", 75, fresh)
	share("3:1, one kept connection", 75, keptGet)

	select {
	case g := <-slow:
		if g.err != nil || g.status != 200 || (g.body != "a" && g.body != "b") {
			t.Errorf("the request in flight when the weights changed: status %d body %q err %v, want 200 from a backend", g.status, g.body, g.err)
		}
	case <-time.After(20 * time.Second):
		t.Error("the request in flight when the weights changed got no answer")
	}
}
