//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The proxy never blocks on its own log: with the adapter's reader stuck, the
// pipe fills (64 KB) and the real nginx must lose log lines, not requests.
func TestStuckLogReaderDoesNotBlockRequests(t *testing.T) {
	nginxPaths(t)
	// An adapter that has stopped reading (SIGSTOP, a hang): nobody drains the pipe.
	stuck := make(chan struct{})
	old := copyLog
	copyLog = func(io.Reader, io.Writer, func(), func()) { <-stuck }
	t.Cleanup(func() { copyLog = old; close(stuck) })
	t.Setenv("ULVO_TEST_NGINX_LOG", "debug") // far more than 64 KB for a few requests

	bk := newBackend("a", nil)
	defer bk.srv.Close()
	one := []sdk.ProxyBackend{{Addr: strings.TrimPrefix(bk.srv.URL, "http://"), Weight: 1}}
	tbl := testTable([]sdk.ProxyHost{{Host: "plain.test", TLS: "off"}}, []sdk.ProxyRoute{
		{ID: "r-0", Host: "plain.test", Path: "/", Backends: one}})
	r := newRig(t, tbl, map[string]*testBackend{"a": bk})

	master := r.n.pid.Load()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/2", master))
	if err != nil {
		t.Fatal(err)
	}
	if !flagSet(string(b), 0o4000) {
		t.Errorf("nginx's descriptor 2 is not O_NONBLOCK: %q", b)
	}

	done := make(chan int, 1)
	go func() { done <- r.keepAlive("plain.test", "/x", 600) }()
	select {
	case st := <-done:
		if st != 200 {
			t.Errorf("status %d", st)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("requests blocked: nginx waits on its log pipe")
	}
}

// flagSet reads the octal "flags:" line of a fdinfo file.
func flagSet(info string, bit int) bool {
	for _, l := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(l, "flags:"); ok {
			var f int
			_, _ = fmt.Sscanf(strings.TrimSpace(v), "%o", &f)
			return f&bit != 0
		}
	}
	return false
}
