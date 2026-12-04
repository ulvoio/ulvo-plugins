package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// The hourly read (here every few milliseconds) runs beside the status line
// and the converge's use of sources(); -race must stay quiet.
func TestIPsReadBesideStatusAndConverge(t *testing.T) {
	e := offEnv(t)
	e.p.opts.ipsEvery = 2 * time.Millisecond
	e.p.startIPs()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if line := e.p.ipsStatusLine(context.Background()); !strings.HasPrefix(line, "Cloudflare's addresses:") {
					t.Error(line)
					return
				}
				if len(e.p.ips.sources()) == 0 {
					t.Error("no sources")
					return
				}
				if len(e.sources(true)) == 0 {
					t.Error("no converge sources")
					return
				}
			}
		}()
	}
	wg.Wait()
	e.p.stopIPs()
	e.p.stopIPs() // twice is fine
	e.p.ips.mu.Lock()
	reason := e.p.ips.reason
	e.p.ips.mu.Unlock()
	if reason != "" {
		t.Fatalf("a failure was recorded: %s", reason)
	}
}

func TestStopIPsLeavesNoReadAfterIt(t *testing.T) {
	e := offEnv(t)
	e.p.opts.ipsEvery = time.Millisecond
	e.p.startIPs()
	time.Sleep(20 * time.Millisecond)
	e.p.stopIPs()
	select {
	case <-e.p.ips.done:
	default:
		t.Fatal("the loop is still running after stopIPs")
	}
	e.p.ips.mu.Lock()
	at := e.p.ips.readAt
	e.p.ips.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	e.p.ips.mu.Lock()
	defer e.p.ips.mu.Unlock()
	if !e.p.ips.readAt.Equal(at) {
		t.Fatal("a read happened after stopIPs")
	}
}
