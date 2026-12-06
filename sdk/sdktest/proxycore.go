package sdktest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The proxy part of the fake core (protocol 0.3). It exists only when the
// manifest lists the extension point "proxy". It owns two real listening
// sockets on the loopback address and hands them to the plugin on
// listeners.sock, like the core hands over ports 80 and 443; it serves
// certificates from a test CA; it records the request lines; and it calls
// the apply and status hooks.

type proxyCert struct {
	chainPEM string
	keyPEM   string
	serial   string
}

type proxyState struct {
	httpLn, httpsLn *net.TCPListener
	edgeLn          *net.TCPListener // protocol 0.4: only when the manifest names the feature "edge"
	dual            bool             // the listeners are dual-stack (see startProxy)
	lsock           net.Listener
	firstApply      chan struct{} // closed when the first apply is sent
	firstOnce       atomic.Bool

	// all under Core.mu
	certs    map[string]proxyCert
	allowed  map[string]bool // certificate IDs of the table in force and the one being sent
	routes   map[string]bool // route IDs of the same tables
	applied  *sdk.ProxyTable
	lines    []sdk.ProxyLine
	gauges   map[string][]int
	dropped  int
	traffic  trafficState
	handoffs int
	gen      uint64
	ops      int
	// the wake call (round 11a): what the case lets the fake core answer, and
	// the route ids it was asked for
	wakeFn    func(id string) sdk.ProxyWakeAnswer
	wakeCalls []string
}

func (c *Core) startProxy() {
	t := c.t
	px := &proxyState{
		firstApply: make(chan struct{}),
		certs:      map[string]proxyCert{},
		allowed:    map[string]bool{},
		routes:     map[string]bool{},
		gauges:     map[string][]int{},
	}
	// Where the host has an IPv6 loopback the listeners are dual-stack, as
	// ":80" and ":443" are in production: an IPv4 visitor reaches them as an
	// IPv4-mapped peer (::ffff:a.b.c.d) and an IPv6 one as itself.
	px.dual = dualStackLoopback()
	listen := func() *net.TCPListener {
		ip := net.IPv4(127, 0, 0, 1)
		if px.dual {
			ip = net.IPv6unspecified
		}
		ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip})
		if err != nil {
			t.Fatalf("sdktest: listen: %v", err)
		}
		return ln
	}
	px.httpLn, px.httpsLn = listen(), listen()
	if contains(c.opts.Manifest.Features, sdk.FeatureEdge) {
		// The gateway address in production, IPv4 only: the cases connect
		// from loopback aliases (127.0.0.2, 127.0.0.3) as the providers' peers.
		eln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatalf("sdktest: listen: %v", err)
		}
		px.edgeLn = eln
		t.Cleanup(func() { _ = eln.Close() })
	}
	ln, err := net.Listen("unix", c.dir+"/"+sdk.ListenersSocket)
	if err != nil {
		t.Fatalf("sdktest: listen: %v", err)
	}
	px.lsock = ln
	c.px = px
	go c.serveListeners()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = px.httpLn.Close()
		_ = px.httpsLn.Close()
	})
}

// serveListeners answers each connection to listeners.sock with one line of
// names and the descriptors (SCM_RIGHTS). Like the real core it answers only
// after hello and once the first apply was sent.
func (c *Core) serveListeners() {
	for {
		conn, err := c.px.lsock.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			select {
			case <-c.helloOK:
			case <-time.After(20 * time.Second):
				return
			}
			select {
			case <-c.px.firstApply:
			case <-time.After(20 * time.Second):
				return
			}
			uc := conn.(*net.UnixConn)
			var fds []int
			var files []interface{ Close() error }
			names := []string{"http", "https"}
			lns := []*net.TCPListener{c.px.httpLn, c.px.httpsLn}
			if c.px.edgeLn != nil {
				names, lns = append(names, sdk.ListenerEdge), append(lns, c.px.edgeLn)
			}
			for _, ln := range lns {
				f, err := ln.File()
				if err != nil {
					return
				}
				files = append(files, f)
				fds = append(fds, int(f.Fd()))
			}
			defer func() {
				for _, f := range files {
					_ = f.Close()
				}
			}()
			line, _ := json.Marshal(sdk.ListenerNames{Names: names})
			_ = uc.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, _, err := uc.WriteMsgUnix(append(line, '\n'), syscall.UnixRights(fds...), nil); err == nil {
				c.mu.Lock()
				c.px.handoffs++
				c.mu.Unlock()
			}
		}()
	}
}

// HTTPAddr is the IPv4 address to dial the "http" listener handed to the plugin.
func (c *Core) HTTPAddr() string { return c.dialAddr(c.px.httpLn, false) }

// HTTPSAddr is the IPv4 address to dial the "https" listener.
func (c *Core) HTTPSAddr() string { return c.dialAddr(c.px.httpsLn, false) }

// EdgeAddr is the IPv4 address to dial the "edge" listener (protocol 0.4); ""
// when the manifest does not name the feature "edge".
func (c *Core) EdgeAddr() string {
	if c.px.edgeLn == nil {
		return ""
	}
	return c.dialAddr(c.px.edgeLn, false)
}

// HTTPAddr6 and HTTPSAddr6 are the IPv6 loopback addresses of the listeners;
// they work only where HasIPv6 is true.
func (c *Core) HTTPAddr6() string { return c.dialAddr(c.px.httpLn, true) }

// HTTPSAddr6 is the IPv6 loopback address of the "https" listener.
func (c *Core) HTTPSAddr6() string { return c.dialAddr(c.px.httpsLn, true) }

// HasIPv6 reports whether the listeners are dual-stack (the host has an IPv6
// loopback): a vector whose peer is ::1 runs only then.
func (c *Core) HasIPv6() bool { return c.px.dual }

func (c *Core) dialAddr(ln *net.TCPListener, v6 bool) string {
	ip := "127.0.0.1"
	if v6 {
		ip = "::1"
	}
	return net.JoinHostPort(ip, strconv.Itoa(ln.Addr().(*net.TCPAddr).Port))
}

// dualStackLoopback reports whether a wildcard IPv6 listener here takes an
// IPv4 and an IPv6 loopback connection.
func dualStackLoopback() bool {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv6unspecified})
	if err != nil {
		return false
	}
	defer ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), time.Second)
		if err != nil {
			return false
		}
		c.Close()
	}
	return true
}

// ListenerHandoffs counts the answers given on listeners.sock.
func (c *Core) ListenerHandoffs() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.px.handoffs
}

// ensureCA creates the test CA; c.mu must be held.
func (c *Core) ensureCA() (*testCA, error) {
	if c.ca == nil {
		ca, err := newCA()
		if err != nil {
			return nil, err
		}
		c.ca = ca
	}
	return c.ca, nil
}

// CAPool returns a pool that trusts the certificates the core serves.
func (c *Core) CAPool() *x509.CertPool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ca, err := c.ensureCA()
	if err != nil {
		c.t.Fatalf("sdktest: CA: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

// IssueCertificate makes a certificate for the names, signed by the test CA,
// and returns its ID ("sha256:" of the leaf, as in the table). It is served
// to the plugin only while the ID is in the table in force or the one being
// sent.
func (c *Core) IssueCertificate(names ...string) string {
	c.t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	ca, err := c.ensureCA()
	if err != nil {
		c.t.Fatalf("sdktest: CA: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		c.t.Fatalf("sdktest: key: %v", err)
	}
	serial := big.NewInt(time.Now().UnixNano())
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(12 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		c.t.Fatalf("sdktest: certificate: %v", err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		c.t.Fatalf("sdktest: key: %v", err)
	}
	sum := sha256.Sum256(der)
	id := "sha256:" + hex.EncodeToString(sum[:])
	c.px.certs[id] = proxyCert{
		chainPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		serial:   serial.String(),
	}
	return id
}

// CertificateSerial is the serial number (decimal) of an issued certificate.
func (c *Core) CertificateSerial(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.px.certs[id].serial
}

func tableCertIDs(t sdk.ProxyTable) []string {
	var ids []string
	for _, h := range t.Hosts {
		if h.TLS == "on" && h.Certificate != "" {
			ids = append(ids, h.Certificate)
		}
	}
	return ids
}

// ProxyApply calls the apply hook with t. An empty OperationID gets a fresh
// one; a zero Generation the next number.
func (c *Core) ProxyApply(ctx context.Context, t sdk.ProxyTable) (sdk.ProxyApplied, error) {
	c.mu.Lock()
	if t.OperationID == "" {
		c.px.ops++
		t.OperationID = fmt.Sprintf("op-%d", c.px.ops)
	}
	if t.Generation == 0 {
		c.px.gen++
		t.Generation = c.px.gen
	} else if t.Generation > c.px.gen {
		c.px.gen = t.Generation
	}
	prevCerts, prevRoutes := c.px.allowed, c.px.routes
	allowed, routes := map[string]bool{}, map[string]bool{}
	for id := range prevCerts {
		allowed[id] = true
	}
	for id := range prevRoutes {
		routes[id] = true
	}
	for _, id := range tableCertIDs(t) {
		allowed[id] = true
	}
	for _, r := range t.Routes {
		routes[r.ID] = true
	}
	c.px.allowed, c.px.routes = allowed, routes
	c.mu.Unlock()
	if c.px.firstOnce.CompareAndSwap(false, true) {
		close(c.px.firstApply)
	}

	var out sdk.ProxyApplied
	err := c.call(ctx, "POST", "/proxy/apply", t, &out)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.px.allowed, c.px.routes = prevCerts, prevRoutes
		return out, err
	}
	// Only the table in force is served from now on.
	c.px.allowed, c.px.routes = map[string]bool{}, map[string]bool{}
	for _, id := range tableCertIDs(t) {
		c.px.allowed[id] = true
	}
	for _, r := range t.Routes {
		c.px.routes[r.ID] = true
	}
	tt := t
	c.px.applied = &tt
	return out, nil
}

// ProxyStatus calls the status hook.
func (c *Core) ProxyStatus(ctx context.Context) (sdk.ProxyStatus, error) {
	var out sdk.ProxyStatus
	err := c.call(ctx, "GET", "/proxy/status", nil, &out)
	return out, err
}

// ProxyLines returns the request lines the plugin sent for route id (all
// routes when id is empty), in order.
func (c *Core) ProxyLines(id string) []sdk.ProxyLine {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []sdk.ProxyLine
	for _, l := range c.px.lines {
		if id == "" || l.ID == id {
			out = append(out, l)
		}
	}
	return out
}

// ProxyGauges returns the in-flight values the plugin sent for route id, in
// order.
func (c *Core) ProxyGauges(id string) []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.px.gauges[id])
}

// ProxyDropped counts the lines the core dropped (unknown route, bad line).
func (c *Core) ProxyDropped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.px.dropped
}

// proxyCertificate serves GET /proxy/certificates/ID.
func (c *Core) proxyCertificate(w http.ResponseWriter, id string) {
	c.mu.Lock()
	cert, ok := c.px.certs[id]
	ok = ok && c.px.allowed[id]
	c.mu.Unlock()
	if !ok {
		c.fail(w, sdk.Errorf(sdk.CodeNotFound, "no such certificate in the table in force"))
		return
	}
	c.reply(w, 200, sdk.ProxyCertificate{ChainPEM: cert.chainPEM, PrivateKeyPEM: cert.keyPEM})
}

// proxyRequests serves POST /proxy/requests: newline-delimited JSON.
func (c *Core) proxyRequests(w http.ResponseWriter, body []byte) {
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64<<10), sdk.MaxRequestsBytes)
	var lines []sdk.ProxyLine
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var l sdk.ProxyLine
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			c.invalid(w, "a line is not JSON")
			return
		}
		lines = append(lines, l)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	counterPart := true // counter and proxy lines stand first in a call (S8)
	for i, l := range lines {
		if l.Counters != nil || l.Proxy != nil {
			if !counterPart {
				c.px.traffic.violate("a counter or proxy line stands after a request line")
			}
			if l.Proxy != nil && i != 0 {
				c.px.traffic.violate("the proxy line stands at %d, not first in the call", i)
			}
			c.takeCounters(l)
			continue
		}
		counterPart = false
		if !c.px.routes[l.ID] {
			c.px.dropped++
			continue
		}
		if l.Method == "" && l.InFlight != nil {
			c.px.gauges[l.ID] = append(c.px.gauges[l.ID], *l.InFlight)
			continue
		}
		c.px.lines = append(c.px.lines, l)
	}
	c.reply(w, 200, struct{}{})
}
