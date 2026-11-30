//go:build linux && containerdemo

package proxyhaproxy_test

// The use test of the image: the real image runs under crun as the core would
// run it (uid 101, no capability, no_new_privs, read-only root, an own network
// namespace, the listeners handed over by listeners.sock), against the fake
// core of sdktest. Run by demo.sh on a server; it needs root, crun, curl and
// openssl. Environment: PODOS_BUNDLE (an unpacked bundle of the image),
// PODOS_NETNS (a network namespace whose address HOSTIP is on the host side
// of a veth).

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

type echo struct {
	name string
	addr string
	mu   sync.Mutex
	last http.Header
}

func newEcho(t *testing.T, ip, name string) *echo {
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatal(err)
	}
	e := &echo{name: name, addr: ln.Addr().String()}
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.last = r.Header.Clone()
		e.mu.Unlock()
		fmt.Fprintf(w, "%s\n", e.name)
		for _, k := range []string{"Podos-Route", "Podos-Client", "Podos-Scheme", "Podos-Request-Id", "X-Forwarded-For", "X-Request-Id"} {
			if v := r.Header.Get(k); v != "" {
				fmt.Fprintf(w, "%s: %s\n", k, v)
			}
		}
	}))
	t.Cleanup(func() { ln.Close() })
	return e
}

func sh(t *testing.T, name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Logf("%s %v: %v", name, args, err)
	}
	return strings.TrimSpace(string(out))
}

func show(t *testing.T, what string, name string, args ...string) string {
	out := sh(t, name, args...)
	t.Logf("\n$ %s %s\n%s", name, strings.Join(args, " "), out)
	return out
}

func TestContainerDemo(t *testing.T) {
	bundle, netns, hostip := os.Getenv("PODOS_BUNDLE"), os.Getenv("PODOS_NETNS"), os.Getenv("HOSTIP")
	if bundle == "" || netns == "" || hostip == "" {
		t.Skip("PODOS_BUNDLE, PODOS_NETNS and HOSTIP are not set")
	}
	core := sdktest.NewCore(t, sdktest.Options{Manifest: sdktest.Manifest{Name: "proxy-haproxy", Version: "0.1.0",
		Protocols: []string{"0.2"}, ExtensionPoints: []string{"proxy"}, Capabilities: []string{"proxy"}}})
	dir := core.Dir()
	_ = filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error { return os.Chmod(p, 0o777) })

	// the bundle: uid 101, no capability, no_new_privs, read-only root, own netns
	raw, err := os.ReadFile(filepath.Join(bundle, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	_ = json.Unmarshal(raw, &cfg)
	pr := cfg["process"].(map[string]any)
	pr["terminal"] = false
	pr["user"] = map[string]any{"uid": 101, "gid": 101}
	pr["args"] = []string{"/usr/local/bin/proxy-haproxy"}
	pr["env"] = []string{"PATH=/usr/local/bin", "PODOS_PLUGIN_DIR=/run/podos-plugin", "PODOS_PROXY_DIR=/run/podos-proxy"}
	pr["noNewPrivileges"] = true
	caps := map[string]any{}
	for _, k := range []string{"bounding", "effective", "inheritable", "permitted", "ambient"} {
		caps[k] = []string{}
	}
	pr["capabilities"] = caps
	pr["rlimits"] = []map[string]any{{"type": "RLIMIT_NOFILE", "hard": 20000, "soft": 20000}}
	cfg["root"].(map[string]any)["readonly"] = true
	lx := cfg["linux"].(map[string]any)
	var nss []any
	for _, n := range lx["namespaces"].([]any) {
		if n.(map[string]any)["type"] != "network" {
			nss = append(nss, n)
		}
	}
	lx["namespaces"] = append(nss, map[string]any{"type": "network", "path": "/var/run/netns/" + netns})
	lx["resources"] = map[string]any{"memory": map[string]any{"limit": 192 << 20}, "pids": map[string]any{"limit": 64}}
	mounts := cfg["mounts"].([]any)
	mounts = append(mounts,
		map[string]any{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "nodev", "size=16m", "mode=1777"}},
		map[string]any{"destination": "/run/podos-proxy", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "nodev", "noexec", "size=32m", "mode=0700", "uid=101", "gid=101"}},
		map[string]any{"destination": "/run/podos-plugin", "type": "bind", "source": dir, "options": []string{"rbind", "rw", "nosuid", "nodev"}})
	cfg["mounts"] = mounts
	raw, _ = json.Marshal(cfg)
	_ = os.WriteFile(filepath.Join(bundle, "config.json"), raw, 0o600)

	root := "/run/crun-s15hap"
	logf, _ := os.Create(filepath.Join(os.Getenv("OUTDIR"), "container.log"))
	cmd := exec.Command("crun", "--root", root, "run", "--bundle", bundle, "s15hap")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		sh(t, "crun", "--root", root, "kill", "s15hap", "TERM")
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(12 * time.Second):
			t.Errorf("the container did not stop within 12 s of SIGTERM")
			sh(t, "crun", "--root", root, "kill", "s15hap", "KILL")
		}
		sh(t, "crun", "--root", root, "delete", "-f", "s15hap")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := core.WaitHello(ctx); err != nil {
		t.Fatalf("no hello: %v", err)
	}
	for _, p := range pids(t, root) {
		st, _ := os.ReadFile("/proc/" + p + "/status")
		var keep []string
		for _, l := range strings.Split(string(st), "\n") {
			if strings.HasPrefix(l, "Uid:") || strings.HasPrefix(l, "CapEff:") || strings.HasPrefix(l, "NoNewPrivs:") {
				keep = append(keep, strings.Join(strings.Fields(l), " "))
			}
		}
		cl, _ := os.ReadFile("/proc/" + p + "/cmdline")
		t.Logf("pid %s: %s: %.50s", p, strings.Join(keep, ", "), strings.ReplaceAll(string(cl), "\x00", " "))
	}
	t.Logf("network namespace of the container: %s, of the host: %s", sh(t, "readlink", "/proc/"+pids(t, root)[0]+"/ns/net"), sh(t, "readlink", "/proc/self/ns/net"))

	a, b, c := newEcho(t, hostip, "A"), newEcho(t, hostip, "B"), newEcho(t, hostip, "C")
	daemon := newEcho(t, hostip, "DAEMON")
	certA := core.IssueCertificate("a.test")
	table := sdk.ProxyTable{DaemonBackend: daemon.addr,
		Limits: sdk.ProxyLimits{HeaderBytes: 65536, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120, BodyIdleTimeoutSeconds: 60,
			DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts:        []sdk.ProxyHost{{Host: "a.test", TLS: "on", Certificate: certA, HSTS: true}, {Host: "b.test", TLS: "off"}, {Host: "d.test", TLS: "off"}},
		StripHeaders: []string{"x-forwarded-port", "x-real-ip", "forwarded", "x-request-id", "x-forwarded-for"}}
	route := func(id, host, path, addr string) sdk.ProxyRoute {
		r := sdk.ProxyRoute{ID: id, Host: host, Path: path, MaxBodyBytes: 32 << 20, ResponseTimeoutSeconds: 30, SecurityHeaders: "default", Backends: []sdk.ProxyBackend{}}
		if addr != "" {
			r.Backends = []sdk.ProxyBackend{{Addr: addr, Weight: 1}}
		}
		return r
	}
	table.Routes = []sdk.ProxyRoute{route("ra", "a.test", "/", a.addr), route("rb", "b.test", "/", b.addr)}
	dr := route("rd", "d.test", "/", "")
	dr.ToDaemon, dr.MaxBodyBytes, dr.ResponseTimeoutSeconds = "server", 0, 0
	table.Routes = append(table.Routes, dr)
	for i := 0; i < 7; i++ { // ten routes in all
		table.Routes = append(table.Routes, route(fmt.Sprintf("rx%d", i), "b.test", fmt.Sprintf("/p%d/", i), c.addr))
	}
	if _, err := core.ProxyApply(ctx, table); err != nil {
		t.Fatalf("apply: %v", err)
	}
	httpA, httpsA := core.HTTPAddr(), core.HTTPSAddr()
	curl := func(host string, extra ...string) string {
		p := portOf(httpA)
		args := append([]string{"-s", "-m", "5", "--resolve", host + ":" + p + ":127.0.0.1", "-i"}, extra...)
		return sh(t, "curl", append(args, "http://"+host+":"+p+"/")...)
	}
	workers := func() string {
		var w []string
		for _, p := range pids(t, root) {
			if cl, _ := os.ReadFile("/proc/" + p + "/cmdline"); strings.Contains(string(cl), "sbin/haproxy") {
				w = append(w, p)
			}
		}
		return strings.Join(w, " ")
	}
	w0 := workers()
	t.Logf("worker pid before: %s", w0)
	t.Log("\n--- host b.test over HTTP:\n" + curl("b.test"))
	out := show(t, "a.test over HTTPS", "curl", "-s", "-m", "5", "-k", "-i", "--resolve", "a.test:"+portOf(httpsA)+":127.0.0.1", "https://a.test:"+portOf(httpsA)+"/")
	if !strings.Contains(out, "A") {
		t.Errorf("a.test did not answer A")
	}
	// a route change with no reload
	table.Routes[1] = route("rb", "b.test", "/", c.addr)
	if _, err := core.ProxyApply(ctx, table); err != nil {
		t.Fatal(err)
	}
	t.Log("\n--- b.test after the route moved to C:\n" + curl("b.test"))
	if w := workers(); w != w0 || w0 == "" {
		t.Errorf("a route change alone reloaded haproxy: %q -> %q", w0, w)
	}
	// a certificate replaced (same host, new certificate: no reload either)
	serial := func() string {
		return sh(t, "sh", "-c", fmt.Sprintf("echo | openssl s_client -connect %s -servername a.test 2>/dev/null | openssl x509 -noout -serial -subject", httpsA))
	}
	s0 := serial()
	table.Hosts[0].Certificate = core.IssueCertificate("a.test")
	if _, err := core.ProxyApply(ctx, table); err != nil {
		t.Fatal(err)
	}
	s1 := serial()
	t.Logf("\n--- certificate before: %s\n--- certificate after:  %s", s0, s1)
	if s0 == s1 {
		t.Errorf("the certificate did not change")
	}
	w1 := workers()
	t.Logf("worker pid after route change and certificate change: %s (before: %s)", w1, w0)
	if w0 != w1 || w0 == "" {
		t.Errorf("a replaced certificate with the same host reloaded haproxy: %q -> %q", w0, w1)
	}
	// to_daemon
	t.Log("\n--- d.test (to_daemon \"server\"), the visitor sent X-Request-Id: evil:\n" + curl("d.test", "-H", "X-Request-Id: evil"))
	t.Log("\n--- a forged Podos-Client to d.test:\n" + curl("d.test", "-H", "Podos-Client: 6.6.6.6"))
	t.Log("\n--- a forged Podos-Client to b.test:\n" + curl("b.test", "-H", "Podos-Client: 6.6.6.6"))
	time.Sleep(2500 * time.Millisecond)
	for _, l := range core.ProxyLines("rb") {
		t.Logf("request line: %+v", l)
	}
	st, err := core.ProxyStatus(ctx)
	t.Logf("status: %+v %v", st, err)
	// memory at rest
	time.Sleep(3 * time.Second)
	tot := 0
	for _, p := range pids(t, root) {
		sm, _ := os.ReadFile("/proc/" + p + "/smaps_rollup")
		for _, l := range strings.Split(string(sm), "\n") {
			if strings.HasPrefix(l, "Pss:") {
				var kb int
				fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "Pss:")), "%d", &kb)
				cl, _ := os.ReadFile("/proc/" + p + "/cmdline")
				t.Logf("PSS %6d kB  pid %s  %.40s", kb, p, strings.ReplaceAll(string(cl), "\x00", " "))
				tot += kb
			}
		}
	}
	t.Logf("PSS total at rest with 10 routes: %d kB", tot)
	ticks := func() (n int) {
		var per []string
		defer func() { t.Logf("ticks by process: %s", strings.Join(per, " ")) }()
		for _, p := range pids(t, root) {
			st, _ := os.ReadFile("/proc/" + p + "/stat")
			f := strings.Fields(string(st[strings.LastIndex(string(st), ")")+2:]))
			var u, s int
			fmt.Sscanf(f[11], "%d", &u)
			fmt.Sscanf(f[12], "%d", &s)
			n += u + s
			per = append(per, fmt.Sprintf("%s=%d", p, u+s))
		}
		return n
	}
	t0 := ticks()
	time.Sleep(60 * time.Second)
	t.Logf("idle CPU of adapter, haproxy over 60 s: %d ticks (1 tick = 10 ms)", ticks()-t0)

	// A slow backend: a normal slow request gives exactly one line, and while it
	// runs the early line has woken the pump (the gauge of the route shows 1); a
	// client that leaves while the backend is slow gives one line, status 499.
	ln, err := net.Listen("tcp", hostip+":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		fmt.Fprintln(w, "slow")
	}))
	table.Routes = append(table.Routes, route("rs", "b.test", "/slow/", ln.Addr().String()))
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second) // ctx ran out during the 60 s of idle
	defer cancel2()
	if _, err := core.ProxyApply(ctx2, table); err != nil {
		t.Fatal(err)
	}
	if w := workers(); w != w0 {
		t.Errorf("a new route reloaded haproxy: %q -> %q", w0, w)
	}
	pt := portOf(httpA)
	slow := func(maxTime string) string {
		return sh(t, "curl", "-s", "-m", maxTime, "-o", "/dev/null", "-w", "%{http_code}", "--resolve", "b.test:"+pt+":127.0.0.1", "http://b.test:"+pt+"/slow/")
	}
	if code := slow("10"); code != "200" {
		t.Errorf("the slow request answered %q", code)
	}
	time.Sleep(2500 * time.Millisecond)
	if ls := core.ProxyLines("rs"); len(ls) != 1 || ls[0].Status != 200 {
		t.Errorf("a normal slow request: want exactly one line with status 200, got %+v", ls)
	}
	if g := core.ProxyGauges("rs"); !slices.Contains(g, 1) {
		t.Errorf("the early line did not wake the pump: gauges of the route %v never showed 1", g)
	}
	_ = slow("1") // curl leaves after one second, the backend needs three
	time.Sleep(4 * time.Second)
	ls := core.ProxyLines("rs")
	t.Logf("lines of the slow route after an aborted request: %+v", ls)
	if len(ls) != 2 || ls[1].Status != 499 {
		t.Errorf("an aborted request: want a second line with status 499, got %+v", ls)
	}
}

// pids returns the processes of the container: its init and all descendants.
func pids(t *testing.T, root string) []string {
	var st struct{ Pid int }
	_ = json.Unmarshal([]byte(sh(t, "crun", "--root", root, "state", "s15hap")), &st)
	all := []string{fmt.Sprint(st.Pid)}
	for i := 0; i < len(all); i++ {
		if kids := strings.Fields(sh(t, "ps", "-o", "pid=", "--ppid", all[i])); len(kids) > 0 {
			all = append(all, kids...)
		}
	}
	return all
}

func portOf(addr string) string { return addr[strings.LastIndex(addr, ":")+1:] }
