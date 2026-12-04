package sdktest

import (
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// Cases of the fixes of round 14c: a marked host whose certificate is not
// ready (the notice route), a wildcard marked host, a 6to4 peer, and a visitor
// whose address is the peer's.

const (
	lockWild     = "*.lockwild.example.com"
	lockWildHost = "x.lockwild.example.com"
	lockNotice80 = "notice80.example.com" // marked, TLS off, a notice route
	lockNoticeTL = "notice.example.com"   // marked, TLS, a notice route
	lockPeer6to4 = "2002:7f00:2::1"       // the 6to4 form of the inside peer 127.0.0.2
)

var proxyLockCases2 = []pcase{
	{"lock_notice_route_on_a_marked_host", caseLockNotice},
	{"lock_wildcard_marked_host", caseLockWildcard},
	{"lock_6to4_peer_of_an_inside_ipv4_is_outside", caseLock6to4},
	{"lock_visitor_equal_to_the_peer_is_served", caseLockVisitorIsPeer},
}

// caseLockNotice: a marked host whose certificate is not ready has its routes
// sent as to_daemon "notice". The table is accepted; an outside peer is 403
// (80 and 443); an inside peer gets the notice with the socket's peer as the
// client, never the visitor header's address.
func caseLockNotice(t *testing.T, f *pfx) {
	l := lockSetup(t, f, func(tb *sdk.ProxyTable) {
		h80, hTLS := plainHost(lockNotice80), f.tlsHost(lockNoticeTL, false, false)
		h80.Proxied, hTLS.Proxied = sdk.ProxiedLock, sdk.ProxiedLock
		n80 := daemonRt("r-n80", lockNotice80, "/", sdk.DaemonNotice)
		n80.PlainOnly = true
		nTLS := daemonRt("r-ntls", lockNoticeTL, "/", sdk.DaemonNotice)
		tb.Hosts = append(tb.Hosts, h80, hTLS)
		tb.Routes = append(tb.Routes, n80, nTLS)
	})
	for _, c := range []struct {
		what string
		tls  bool
		host string
	}{{"80", false, lockNotice80}, {"443", true, lockNoticeTL}, {"80, a TLS host", false, lockNoticeTL}} {
		before := len(f.daemon.seen())
		for _, lines := range [][]string{{visitorHdr(lockVisitor)}, nil} {
			if st, raw := l.get(lockOut, c.tls, c.host, "/", lines...); st != 403 || bodyOf(raw) != lockBody403 {
				t.Errorf("notice host on %s, peer outside: want 403 %q, got %d (%q)", c.what, lockBody403, st, raw)
			}
		}
		if n := len(f.daemon.seen()); n != before {
			t.Errorf("notice host on %s: an outside peer reached the daemon", c.what)
		}
	}
	for _, c := range []struct {
		what string
		tls  bool
		host string
	}{{"80", false, lockNotice80}, {"443", true, lockNoticeTL}} {
		for _, lines := range [][]string{{visitorHdr(lockVisitor)}, nil} {
			before := len(f.daemon.seen())
			if st, raw := l.get(lockIn, c.tls, c.host, "/", lines...); st != 200 {
				t.Errorf("notice host on %s, peer inside (header %v): want 200, got %d (%q)", c.what, lines != nil, st, raw)
				continue
			}
			d := f.daemon.seen()
			if len(d) != before+1 {
				t.Errorf("notice host on %s: the daemon got %d requests, want 1", c.what, len(d)-before)
				continue
			}
			last := d[len(d)-1]
			if v := last.Header.Get("Podos-Client"); v != lockIn {
				t.Errorf("notice host on %s: Podos-Client %q, want the peer %s", c.what, v, lockIn)
			}
			if v := last.Header.Get("X-Forwarded-For"); v != lockIn {
				t.Errorf("notice host on %s: X-Forwarded-For %q, want the peer %s", c.what, v, lockIn)
			}
		}
	}
}

// caseLockWildcard: a marked wildcard host locks every name under it.
func caseLockWildcard(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	wild := l.app
	tb := *f.core.px.applied
	tb.Generation, tb.OperationID = 0, ""
	h := plainHost(lockWild)
	h.Proxied = sdk.ProxiedLock
	tb.Hosts = append(append([]sdk.ProxyHost{}, tb.Hosts...), h)
	tb.Routes = append(append([]sdk.ProxyRoute{}, tb.Routes...), rt("r-wild", lockWild, "/", wild))
	f.apply(tb)
	before := l.counts()
	if st, raw := l.get(lockOut, false, lockWildHost, "/w", visitorHdr(lockVisitor)); st != 403 || bodyOf(raw) != lockBody403 {
		t.Errorf("a wildcard marked host, peer outside: want 403 %q, got %d (%q)", lockBody403, st, raw)
	}
	l.untouched("a wildcard marked host, peer outside", before)
	if st, raw := l.get(lockIn, false, lockWildHost, "/w", visitorHdr(lockVisitor)); st != 200 {
		t.Fatalf("a wildcard marked host, peer inside: want 200, got %d (%q)", st, raw)
	}
	if v := wild.last().Header.Get("X-Forwarded-For"); v != lockVisitor {
		t.Errorf("a wildcard marked host, peer inside: X-Forwarded-For %q, want the visitor %s", v, lockVisitor)
	}
	if st, _ := l.get(lockIn, false, lockWildHost, "/w"); st != 400 {
		t.Errorf("a wildcard marked host, peer inside, no header: want 400, got %d", st)
	}
}

// caseLock6to4: the sources are IPv4 ranges; a peer that is the 6to4 form of an
// inside IPv4 address is no peer inside (a proxy must not read it as its
// embedded IPv4 address).
func caseLock6to4(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	before := l.counts()
	for _, c := range []struct {
		tls  bool
		host string
	}{{true, lockHost}, {false, lockPlain}} {
		st, raw := l.get(lockPeer6to4, c.tls, c.host, "/6to4", visitorHdr(lockVisitor))
		if st != 403 || bodyOf(raw) != lockBody403 {
			t.Errorf("a 6to4 peer of an inside IPv4 (tls %v): want 403 %q, got %d (%q)", c.tls, lockBody403, st, raw)
		}
	}
	l.untouched("a 6to4 peer", before)
	// the IPv4 peer itself, and an IPv6 range, still match
	if st, _ := l.get(lockIn, true, lockHost, "/", visitorHdr(lockVisitor)); st != 200 {
		t.Errorf("the inside IPv4 peer: want 200, got %d", st)
	}
	if st, _ := l.get(lockIn6, true, lockHost, "/", visitorHdr(lockVisitor)); st != 200 {
		t.Errorf("the inside IPv6 peer: want 200, got %d", st)
	}
}

// caseLockVisitorIsPeer: a visitor header that carries the peer's own address
// is a good header (the origin is reached directly by the tunnel's own host,
// say): served, the client is that address.
func caseLockVisitorIsPeer(t *testing.T, f *pfx) {
	l := lockSetup(t, f, nil)
	for _, tls := range []bool{true, false} {
		host := lockHost
		if !tls {
			host = lockPlain
		}
		if st, raw := l.get(lockIn, tls, host, "/same", visitorHdr(lockIn)); st != 200 {
			t.Fatalf("a visitor equal to the peer (tls %v): want 200, got %d (%q)", tls, st, raw)
		}
		if v := l.app.last().Header.Get("X-Forwarded-For"); v != lockIn {
			t.Errorf("a visitor equal to the peer (tls %v): X-Forwarded-For %q, want %s", tls, v, lockIn)
		}
	}
	// An IPv6 peer is not mapped, so its address is the very bytes of src: the
	// comparison of a failed set-src with the peer would refuse it. Last: the
	// case is skipped where the host has no IPv6.
	if st, raw := l.get(lockIn6, true, lockHost, "/same6", visitorHdr(lockIn6)); st != 200 {
		t.Fatalf("an IPv6 visitor equal to the peer: want 200, got %d (%q)", st, raw)
	}
	if v := l.app.last().Header.Get("X-Forwarded-For"); v != lockIn6 {
		t.Errorf("an IPv6 visitor equal to the peer: X-Forwarded-For %q, want %s", v, lockIn6)
	}
}
