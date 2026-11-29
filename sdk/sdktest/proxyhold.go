package sdktest

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// HoldProxy is for measuring a proxy at rest (the footprint): it applies a
// table of routes with one backend each, sends a few requests over both
// schemes, lets the proxy settle, writes the file ready, and holds the proxy
// up until the file stop exists (at most maxWait). Nothing is asserted.
func HoldProxy(t *testing.T, tg ProxyTarget, routes int, ready, stop string, maxWait time.Duration) {
	f := newPfx(t, tg)
	var hosts []sdk.ProxyHost
	var rs []sdk.ProxyRoute
	for i := 0; i < routes; i++ {
		host := fmt.Sprintf("s%d.bench.test", i)
		hosts = append(hosts, f.tlsHost(host, false, false))
		rs = append(rs, rt(fmt.Sprintf("r-%d", i), host, "/", newBackend(t, host, nil)))
	}
	f.apply(f.table(hosts, rs...))
	for _, r := range rs {
		for _, scheme := range []string{"http", "https"} {
			if a := f.get(scheme, r.Host, "/", nil); a.StatusCode != 200 {
				t.Fatalf("%s %s: %d", scheme, r.Host, a.StatusCode)
			}
		}
	}
	time.Sleep(10 * time.Second)
	if err := os.WriteFile(ready, []byte("ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(maxWait); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if _, err := os.Stat(stop); err == nil {
			return
		}
	}
}
