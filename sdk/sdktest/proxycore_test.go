package sdktest

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

type stubProxy struct {
	tables atomic.Int32
	size   atomic.Int64
}

func (s *stubProxy) Apply(ctx context.Context, t sdk.ProxyTable) (sdk.ProxyApplied, error) {
	s.tables.Add(1)
	s.size.Store(int64(len(t.Routes)))
	return sdk.ProxyApplied{Generation: t.Generation}, nil
}

func (s *stubProxy) Status(context.Context) (sdk.ProxyStatus, error) {
	return sdk.ProxyStatus{Running: true, Software: "stub"}, nil
}

func stubCore(t *testing.T) (*Core, *stubProxy) {
	m := Manifest{Name: "stub", Version: "0.0.1", ExtensionPoints: []string{sdk.ExtProxy}, Capabilities: []string{sdk.CapProxy}}
	core := NewCore(t, Options{Manifest: m})
	sp := &stubProxy{}
	core.StartReady(sdk.Plugin{Name: "stub", Version: "0.0.1", Proxy: sp})
	return core, sp
}

func TestProxyHelloIs02(t *testing.T) {
	core, _ := stubCore(t)
	h := core.Hellos()
	if len(h) != 1 || h[0].Protocols[0] != "0.3" || h[0].ExtensionPoints[0] != "proxy" {
		t.Fatalf("hello: %+v", h)
	}
}

func TestProxyApplyLimitsAndOperationID(t *testing.T) {
	core, sp := stubCore(t)
	ctx := context.Background()
	// 3 MiB of table is over the 1 MiB of the protocol but under 8 MiB.
	big := sdk.ProxyTable{Hosts: []sdk.ProxyHost{}, Routes: make([]sdk.ProxyRoute, 0)}
	for i := 0; i < 15000; i++ {
		big.Routes = append(big.Routes, sdk.ProxyRoute{ID: "r-" + strings.Repeat("x", 150), Host: "h", Path: "/", Backends: []sdk.ProxyBackend{}})
	}
	if _, err := core.ProxyApply(ctx, big); err != nil || sp.size.Load() != 15000 {
		t.Fatalf("a table of about 3 MiB must be accepted: %v", err)
	}
	huge := big
	huge.Routes = make([]sdk.ProxyRoute, 0, 60000)
	for i := 0; i < 60000; i++ {
		huge.Routes = append(huge.Routes, sdk.ProxyRoute{ID: "r-" + strings.Repeat("x", 150), Host: "h", Path: "/", Backends: []sdk.ProxyBackend{}})
	}
	if _, err := core.ProxyApply(ctx, huge); err == nil {
		t.Fatalf("a table over 8 MiB must be refused")
	}
	for _, op := range []string{"", "bad id!", strings.Repeat("a", 129)} {
		raw, err := core.Raw(ctx, "POST", sdk.HookApply, nil, []byte(`{"operation_id":"`+op+`"}`))
		if err != nil || raw.Status != 400 {
			t.Fatalf("operation_id %q: want 400, got %v %v", op, raw, err)
		}
	}
	st, err := core.ProxyStatus(ctx)
	if err != nil || !st.Running || st.Software != "stub" {
		t.Fatalf("status: %+v %v", st, err)
	}
}

func TestProviderPluginHasNoProxyHooks(t *testing.T) {
	m := Manifest{Name: "dnsonly", Version: "0.0.1", ExtensionPoints: []string{}, Capabilities: []string{}}
	core := NewCore(t, Options{Manifest: m})
	core.StartReady(sdk.Plugin{Name: "dnsonly", Version: "0.0.1"})
	raw, err := core.Raw(context.Background(), "GET", sdk.HookStatus, nil, nil)
	if err != nil || raw.Status != 404 {
		t.Fatalf("a plugin without Proxy must answer not_found: %v %v", raw, err)
	}
	if h := core.Hellos(); h[0].Protocols[0] != sdk.ProtocolVersion {
		t.Fatalf("a provider plugin speaks %s, got %v", sdk.ProtocolVersion, h[0].Protocols)
	}
}

func TestListenersAndCertificates(t *testing.T) {
	core, _ := stubCore(t)
	ctx := context.Background()
	id := core.IssueCertificate("a.example.com")
	// The core hands the listeners over only once the first apply was sent.
	got := make(chan []sdk.Listener, 1)
	go func() {
		ls, err := sdk.ListenersIn(ctx, core.Dir())
		if err != nil {
			t.Error(err)
		}
		got <- ls
	}()
	select {
	case <-got:
		t.Fatal("listeners handed over before the first apply")
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := core.ProxyApply(ctx, sdk.ProxyTable{Hosts: []sdk.ProxyHost{{Host: "a.example.com", TLS: "on", Certificate: id}}, Routes: []sdk.ProxyRoute{}}); err != nil {
		t.Fatal(err)
	}
	ls := <-got
	if len(ls) != 2 || ls[0].Name != "http" || ls[1].Name != "https" {
		t.Fatalf("listeners: %+v", ls)
	}
	for i, l := range ls {
		ln, err := net.FileListener(l.File)
		if err != nil {
			t.Fatal(err)
		}
		// the listener is dual-stack where the host has an IPv6 loopback
		// (its address is the wildcard) and IPv4 loopback only elsewhere; the
		// core dials it at the address of the same port
		want := []string{core.HTTPAddr(), core.HTTPSAddr()}[i]
		_, port, _ := net.SplitHostPort(want)
		bound := "127.0.0.1:" + port
		if core.HasIPv6() {
			bound = "[::]:" + port
		}
		if ln.Addr().String() != bound {
			t.Errorf("listener %s: %s, want %s", l.Name, ln.Addr(), bound)
		}
		ln.Close()
		l.File.Close()
	}
	c := sdk.ClientFor(core.Dir())
	defer c.Close()
	cert, err := c.ProxyCertificate(ctx, id)
	if err != nil || !strings.Contains(cert.ChainPEM, "BEGIN CERTIFICATE") || !strings.Contains(cert.PrivateKeyPEM, "PRIVATE KEY") {
		t.Fatalf("certificate: %v", err)
	}
	if _, err := c.ProxyCertificate(ctx, "sha256:"+strings.Repeat("0", 64)); err == nil {
		t.Fatal("an ID outside the table in force must be refused")
	}
	if _, err := c.ProxyCertificate(ctx, "../hello"); err == nil {
		t.Fatal("an invalid ID must be refused")
	}
}

func TestProxyRequestsSplitsAtOneMiB(t *testing.T) {
	core, _ := stubCore(t)
	ctx := context.Background()
	if _, err := core.ProxyApply(ctx, sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1"}}, Hosts: []sdk.ProxyHost{}}); err != nil {
		t.Fatal(err)
	}
	c := sdk.ClientFor(core.Dir())
	defer c.Close()
	var lines []sdk.ProxyLine
	for i := 0; i < 5000; i++ {
		lines = append(lines, sdk.ProxyLine{ID: "r-1", Method: "GET", Host: "h", Path: "/" + strings.Repeat("p", 400), Status: 200})
	}
	if err := c.ProxyRequests(ctx, lines); err != nil {
		t.Fatal(err)
	}
	posts := 0
	for _, r := range core.Requests() {
		if r.Path == "/proxy/requests" {
			posts++
		}
	}
	if posts < 2 {
		t.Fatalf("2 MiB of lines went in %d call(s); each call is at most 1 MiB", posts)
	}
	if got := len(core.ProxyLines("r-1")); got != 5000 {
		t.Fatalf("the core got %d lines, want 5000", got)
	}
	// A line of a route that is not in the table is dropped and counted.
	if err := c.ProxyRequests(ctx, []sdk.ProxyLine{{ID: "r-unknown", Method: "GET"}}); err != nil || core.ProxyDropped() != 1 {
		t.Fatalf("unknown route: dropped %d, err %v", core.ProxyDropped(), err)
	}
}
