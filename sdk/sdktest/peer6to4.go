package sdktest

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// The 6to4 peers of the lock cases (2002::/16, the form of an IPv4 address as an
// IPv6 one). They need a local route on lo, as the documentation peers do.
var (
	peer6to4Once sync.Once
	peer6to4Err  error
)

func ensure6to4Route() error {
	peer6to4Once.Do(func() {
		if runtime.GOOS != "linux" {
			peer6to4Err = fmt.Errorf("%w: IPv6 source addresses of 2002::/16 need Linux (a local route on lo)", errPeerUnusable)
			return
		}
		if canBindFrom("2002:7f00:2::1") {
			return
		}
		out, err := execIP("-6", "route", "replace", "local", "2002::/16", "dev", "lo")
		if err != nil {
			peer6to4Err = fmt.Errorf("%w: cannot add the local route 2002::/16 on lo (run as root): %v %s", errPeerUnusable, err, strings.TrimSpace(out))
			return
		}
		if !canBindFrom("2002:7f00:2::1") {
			peer6to4Err = fmt.Errorf("%w: cannot bind a source address of 2002::/16 although the route is set; run: sysctl -w net.ipv6.ip_nonlocal_bind=1 (as root)", errPeerUnusable)
		}
	})
	return peer6to4Err
}

func is6to4(a netip.Addr) bool { return netip.MustParsePrefix("2002::/16").Contains(a) }

// canBindFrom is canBindPeer for one source address.
func canBindFrom(src string) bool {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp6", l.Addr().String())
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func execIP(args ...string) (string, error) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	return string(out), err
}
