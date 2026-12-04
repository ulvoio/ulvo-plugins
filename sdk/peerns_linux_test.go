//go:build linux

package sdk

import (
	"net"
	"path/filepath"
	"testing"
)

// A peer in our own pid namespace (here: this very process) has a pid in it,
// so it is not outside. That a peer of another namespace reads as pid 0 is
// shown by hand with unshare (round 14d), not here: a test cannot leave its
// own namespace.
func TestPeerOutsideSelfIsInside(t *testing.T) {
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); done <- c }()
	cl, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	c := <-done
	defer c.Close()
	out, err := peerOutside(c)
	if err != nil || out {
		t.Errorf("peerOutside of a peer in the same namespace = %v, %v; want false, nil", out, err)
	}
	if _, err := peerOutside(cl.(*net.UnixConn)); err != nil {
		t.Errorf("client side: %v", err)
	}
	tc, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	go func() {
		c, _ := tc.Accept()
		if c != nil {
			defer c.Close()
		}
	}()
	x, _ := net.Dial("tcp", tc.Addr().String())
	defer x.Close()
	if out, err := peerOutside(x); err == nil || out {
		t.Errorf("a TCP connection is judged: %v, %v", out, err)
	}
}
