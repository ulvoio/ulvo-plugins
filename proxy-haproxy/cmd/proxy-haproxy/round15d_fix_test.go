package main

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Two reads must not be on the stats socket at once: the count of commands is
// taken after the reply and belongs to it only when no other read intervenes.
func TestOwnCountersReadsDoNotOverlap(t *testing.T) {
	dir, err := os.MkdirTemp("", "hap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var active, peak atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n := active.Add(1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				buf := make([]byte, 64)
				_, _ = c.Read(buf)
				time.Sleep(10 * time.Millisecond)
				_, _ = c.Write([]byte("Pid: 10\nCumReq: 1\nCumConns: 1\nDroppedLogs: 0\n"))
				active.Add(-1)
			}()
		}
	}()
	o := &ownCounters{rc: rtClient{sock: sock, calls: new(atomic.Uint64)}}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); o.read() }()
	}
	wg.Wait()
	if peak.Load() != 1 {
		t.Errorf("%d reads were on the socket at once, want 1", peak.Load())
	}
}
