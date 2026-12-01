package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// fakeRuntime is a runtime socket that knows servers with open sessions: it
// refuses `del server` while a server has any, as HAProxy does.
type fakeRuntime struct {
	mu       sync.Mutex
	sessions map[string]int // "backend/server" to open sessions
	servers  map[string]bool
	cmds     []string
}

func newFakeRuntime(t *testing.T, servers ...string) (*fakeRuntime, rtClient) {
	t.Helper()
	f := &fakeRuntime{sessions: map[string]int{}, servers: map[string]bool{}}
	for _, s := range servers {
		f.servers[s] = true
	}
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
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 512)
			n, _ := c.Read(buf)
			_, _ = c.Write([]byte(f.answer(strings.TrimSpace(string(buf[:n])))))
			c.Close()
		}
	}()
	return f, rtClient{sock: sock}
}

func (f *fakeRuntime) answer(cmd string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)
	w := strings.Fields(cmd)
	switch {
	case cmd == "show info":
		return "Pid: 10\nCumReq: 0\n"
	case strings.HasPrefix(cmd, "del server "):
		s := w[2]
		if !f.servers[s] {
			return "No such server.\n"
		}
		if f.sessions[s] > 0 {
			return "Server still has connections attached to it, cannot remove it.\n"
		}
		delete(f.servers, s)
		return "Server deleted.\n"
	case strings.HasPrefix(cmd, "add server "):
		f.servers[w[2]] = true
		return "New server registered.\n"
	case strings.HasPrefix(cmd, "unpublish backend"):
		return "Backend unpublished.\n"
	case strings.HasPrefix(cmd, "del backend"):
		return "Backend deleted.\n"
	}
	return "" // set server ...
}

func (f *fakeRuntime) setSessions(s string, n int) {
	f.mu.Lock()
	f.sessions[s] = n
	f.mu.Unlock()
}

func (f *fakeRuntime) count(prefix string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeRuntime) has(s string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.servers[s]
}

func leaveProxy(t *testing.T, rc rtClient) *proxy {
	t.Helper()
	delWait = time.Millisecond
	leaveEvery = time.Hour // a test that wants the background retry sets its own
	p := &proxy{rc: rc, h: &haproxy{cur: &child{pid: 10}}, stop: make(chan struct{})}
	t.Cleanup(func() {
		p.op.Lock()
		p.clearLeaving()
		p.op.Unlock()
		delWait, leaveEvery = 100*time.Millisecond, time.Second
	})
	return p
}

func leaveModel(t *testing.T, routes map[string][]string) *model {
	t.Helper()
	tb := sdk.ProxyTable{DaemonBackend: "10.90.0.1:7891", Limits: testLimits()}
	for id, addrs := range routes {
		r := sdk.ProxyRoute{ID: id, Host: id + ".example.com", Path: "/"}
		for _, a := range addrs {
			r.Backends = append(r.Backends, sdk.ProxyBackend{Addr: a})
		}
		tb.Routes = append(tb.Routes, r)
	}
	return mustParse(t, tb)
}

const (
	addrA = "10.88.0.2:8080"
	addrB = "10.88.0.3:8080"
	srvB  = "r_r1/" + addrB
)

func snap(m *model) snapshot { return snapshot{m: m} }

func TestLeavingServerIsKeptWithoutReload(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB)
	f.setSessions(srvB, 2)
	p := leaveProxy(t, rc)
	have := leaveModel(t, map[string][]string{"r1": {addrA, addrB}})
	want := leaveModel(t, map[string][]string{"r1": {addrA}})
	if err := p.pushRuntime(snap(have), snap(want)); err != nil {
		t.Fatalf("push: %v (a server with sessions must not need a reload)", err)
	}
	if f.count("set server "+srvB+" state maint") != 1 || !f.has(srvB) {
		t.Fatal("the server must be in maintenance and still exist")
	}
	if _, ok := p.leave[srvB]; !ok {
		t.Fatal("the server is not remembered as leaving")
	}
	// the sessions end: the next push deletes it first
	f.setSessions(srvB, 0)
	if err := p.pushRuntime(snap(want), snap(want)); err != nil {
		t.Fatal(err)
	}
	if f.has(srvB) || len(p.leave) != 0 {
		t.Error("the leaving server was not deleted at the next push")
	}
}

func TestLeavingServerIsDeletedInTheBackground(t *testing.T) {
	f, rc := newFakeRuntime(t, srvB)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	leaveEvery = 5 * time.Millisecond
	p.op.Lock()
	err := p.retire("r1", backend{Name: addrB, Addr: addrB})
	p.op.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if !f.has(srvB) {
		t.Fatal("deleted while it still has a session")
	}
	f.setSessions(srvB, 0)
	deadline := time.Now().Add(2 * time.Second)
	for f.has(srvB) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.has(srvB) {
		t.Fatal("the background retry did not delete the server")
	}
	// the retry stops by itself once nothing leaves
	time.Sleep(30 * time.Millisecond)
	p.op.Lock()
	defer p.op.Unlock()
	if p.leaveTimer != nil || len(p.leave) != 0 {
		t.Error("the retry timer still runs with nothing leaving")
	}
}

func TestLeavingServerComesBack(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	both := leaveModel(t, map[string][]string{"r1": {addrA, addrB}})
	one := leaveModel(t, map[string][]string{"r1": {addrA}})
	if err := p.pushRuntime(snap(both), snap(one)); err != nil {
		t.Fatal(err)
	}
	if err := p.pushRuntime(snap(one), snap(both)); err != nil {
		t.Fatalf("a leaving server back in the table: %v", err)
	}
	if f.count("add server "+srvB) != 0 || f.count("set server "+srvB+" state ready") != 1 || len(p.leave) != 0 {
		t.Error("the server must be made ready again, not added")
	}
}

func TestLeavingServerWithAnotherAddressNeedsReload(t *testing.T) {
	_, rc := newFakeRuntime(t)
	p := leaveProxy(t, rc)
	p.leave = map[string]leavingServer{srvB: {addr: "10.88.9.9:8080", since: time.Now()}}
	if _, err := p.reviveLeaving("r1", backend{Name: addrB, Addr: addrB}); !errors.Is(err, errNeedReload) {
		t.Errorf("got %v, want errNeedReload", err)
	}
}

// Round 15f-1, S6 (F25): a route that leaves while a request is in flight on
// it makes no reload. Its backend waits with the leaving server and is deleted
// when the last server is gone; the route may come back meanwhile.
func TestRouteRemovedWithLeavingServerKeepsItsBackend(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB, "r_r2/"+addrA)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	have := leaveModel(t, map[string][]string{"r1": {addrA, addrB}, "r2": {addrA}})
	one := leaveModel(t, map[string][]string{"r1": {addrA}, "r2": {addrA}})
	if err := p.pushRuntime(snap(have), snap(one)); err != nil {
		t.Fatal(err)
	}
	gone := leaveModel(t, map[string][]string{"r2": {addrA}})
	if err := p.pushRuntime(snap(one), snap(gone)); err != nil {
		t.Fatalf("a route that leaves with a request in flight: %v (no reload for it)", err)
	}
	if f.count("del backend r_r1") != 0 || !p.leaveBe["r1"] {
		t.Error("the backend of the route must wait with its leaving server")
	}
	// the request ends: the next push (or the background retry) finishes it
	f.setSessions(srvB, 0)
	if err := p.pushRuntime(snap(gone), snap(gone)); err != nil {
		t.Fatal(err)
	}
	if f.count("del backend r_r1") != 1 || len(p.leaveBe) != 0 || len(p.leave) != 0 || f.has(srvB) {
		t.Errorf("the backend was not deleted after its last server: del backend %d, waiting %v, leaving %v", f.count("del backend r_r1"), p.leaveBe, p.leave)
	}
}

func TestRouteRemovedWithLeavingServerComesBack(t *testing.T) {
	f, rc := newFakeRuntime(t, "r_r1/"+addrA, srvB, "r_r2/"+addrA)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	have := leaveModel(t, map[string][]string{"r1": {addrA, addrB}, "r2": {addrA}})
	gone := leaveModel(t, map[string][]string{"r2": {addrA}})
	if err := p.pushRuntime(snap(have), snap(gone)); err != nil {
		t.Fatal(err)
	}
	if err := p.pushRuntime(snap(gone), snap(have)); err != nil {
		t.Fatalf("the route back in the table: %v", err)
	}
	if f.count("add backend r_r1") != 0 || f.count("publish backend r_r1") != 0 || len(p.leaveBe) != 0 {
		t.Error("a backend that was still there must be taken back, not added")
	}
	if f.count("set server "+srvB+" state ready") != 1 {
		t.Error("the leaving server must be made ready again")
	}
}

func TestRouteRemovedWithLeavingServerDeletedInTheBackground(t *testing.T) {
	f, rc := newFakeRuntime(t, srvB)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	leaveEvery = 5 * time.Millisecond
	have := leaveModel(t, map[string][]string{"r1": {addrB}, "r2": {addrA}})
	gone := leaveModel(t, map[string][]string{"r2": {addrA}})
	f.mu.Lock()
	f.servers["r_r2/"+addrA] = true
	f.mu.Unlock()
	p.op.Lock()
	err := p.pushRuntime(snap(have), snap(gone))
	p.op.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.setSessions(srvB, 0)
	deadline := time.Now().Add(2 * time.Second)
	for f.count("del backend r_r1") == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if f.count("del backend r_r1") != 1 {
		t.Fatal("the background retry did not delete the backend")
	}
	time.Sleep(30 * time.Millisecond)
	p.op.Lock()
	defer p.op.Unlock()
	if p.leaveTimer != nil || len(p.leaveBe) != 0 {
		t.Error("the retry timer still runs with nothing leaving")
	}
}

func TestLeavingSetIsBounded(t *testing.T) {
	f, rc := newFakeRuntime(t)
	p := leaveProxy(t, rc)
	var err error
	for i := 0; i <= leaveMax && err == nil; i++ {
		name := fmt.Sprintf("10.89.%d.1:80", i)
		s := "r_r1/" + name
		f.mu.Lock()
		f.servers[s], f.sessions[s] = true, 1
		f.mu.Unlock()
		err = p.retire("r1", backend{Name: name, Addr: name})
	}
	if !errors.Is(err, errNeedReload) {
		t.Errorf("past %d leaving servers: got %v, want errNeedReload", leaveMax, err)
	}
	p.clearLeaving()
	if len(p.leave) != 0 {
		t.Error("clearLeaving left servers")
	}
}

func TestOldLeavingServerEndsInReload(t *testing.T) {
	f, rc := newFakeRuntime(t, srvB)
	f.setSessions(srvB, 1)
	p := leaveProxy(t, rc)
	p.leave = map[string]leavingServer{srvB: {addr: addrB, since: time.Now().Add(-leaveMaxAge - time.Second)}}
	m := leaveModel(t, map[string][]string{"r1": {addrA}})
	if err := p.pushRuntime(snap(m), snap(m)); !errors.Is(err, errNeedReload) {
		t.Errorf("got %v, want errNeedReload", err)
	}
}
