package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// A fake stats socket that answers `show info` from a script, one reply for
// each connection.
func scriptedSocket(t *testing.T, replies []string) string {
	t.Helper()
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
	var mu sync.Mutex
	next := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			r := replies[min(next, len(replies)-1)]
			next++
			mu.Unlock()
			buf := make([]byte, 64)
			_, _ = c.Read(buf)
			_, _ = c.Write([]byte(r))
			c.Close()
		}
	}()
	return sock
}

func infoReply(pid int, req uint64) string {
	return fmt.Sprintf("Pid: %d\nCumReq: %d\nCumConns: 0\nDroppedLogs: 0\n", pid, req)
}

// The readiness polls of a reload are commands too: those the old process
// answered, or that nobody did, must not be taken off the new process's count.
func TestOwnCountersAcrossReloadKeepsEveryRequest(t *testing.T) {
	sock := scriptedSocket(t, []string{
		infoReply(10, 101), // fold: 100 requests and this command
		infoReply(10, 105), // a poll the old process still answered: 3 more requests
		infoReply(20, 1),   // the first poll of the new process: this command only
		infoReply(20, 52),  // a read: 50 requests and 2 commands
	})
	o := &ownCounters{rc: rtClient{sock: sock, calls: new(atomic.Uint64)}}
	o.fold()
	if _, err := o.probe(); err != nil {
		t.Fatal(err)
	}
	if _, err := o.probe(); err != nil {
		t.Fatal(err)
	}
	got := o.read()
	// old: 105 less its 2 commands = 103; new: 52 less its 2 commands = 50
	if want := uint64(103 + 50); got.ProxyRequests != want {
		t.Errorf("proxy requests %d, want %d", got.ProxyRequests, want)
	}
}
