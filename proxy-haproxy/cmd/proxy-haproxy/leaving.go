package main

import (
	"strings"
	"time"
)

// A server that left the table but still holds connections cannot be deleted:
// HAProxy refuses `del server` until its last session ends. It stays in
// maintenance (no new request) in the running process as a leaving server. A
// reload would move its sessions to the old process, where `show stat` of the
// new one no longer counts them and the core would stop the replica while a
// download is still running. So nothing is reloaded for it: the backend's
// `scur` keeps counting its sessions, and the plugin retries the delete until
// HAProxy accepts it.
//
// The written files never hold a leaving server (they describe the table
// wanted), so any reload for another reason drops them, and the set is then
// emptied. All of it is touched with p.op held, like every apply.

const (
	leaveMax      = 64               // leaving servers held; over it the push reloads
	leaveMaxAge   = 5 * time.Minute  // older: the next push reloads, so nothing stays forever
	leaveSlowDown = 10 * time.Second // retry pause once a server is past leaveMaxAge
)

// leaveEvery is the pause between the background retries.
var leaveEvery = time.Second

type leavingServer struct {
	addr   string
	weight int // what the running process holds for it
	since  time.Time
}

// leaveKey is the name of a server in the runtime commands: backend/server.
func leaveKey(id, name string) string { return "r_" + id + "/" + name }

// A route that leaves the table while a request is in flight on it (round
// 15f-1, S6, rule F25) is handled the same way: its servers stay leaving, and
// so does its backend, which HAProxy cannot delete while a server exists in it.
// The maps no longer name the route (pushMaps runs before), so nothing new
// reaches the backend; once its last server is deleted the backend is
// unpublished and deleted by the same retry (finishBackends). No reload is made
// for it, so the request in flight, a download, a long upload, is never cut.
// The route may come back meanwhile: pushRuntime then takes the backend again.

// retireBackend removes the backend of a route that left the table, or keeps it
// as a leaving backend while one of its servers is still leaving.
func (p *proxy) retireBackend(id string) error {
	if p.leavingIn(id) {
		if p.leaveBe == nil {
			p.leaveBe = map[string]bool{}
		}
		p.leaveBe[id] = true
		p.armLeave()
		return nil
	}
	return p.deleteBackend(id)
}

func (p *proxy) deleteBackend(id string) error {
	if err := p.rc.runOK("unpublish backend r_"+id, "Backend unpublished."); err != nil {
		return err
	}
	return p.rc.runOK("del backend r_"+id, "Backend deleted.")
}

// finishBackends deletes the backends of routes that left, whose servers are
// all gone now. A failure keeps the backend for the next try.
func (p *proxy) finishBackends() {
	for id := range p.leaveBe {
		if p.leavingIn(id) {
			continue
		}
		if err := p.deleteBackend(id); err == nil {
			delete(p.leaveBe, id)
		}
	}
}

// retire takes a server that left the table out of the running process: it is
// put in maintenance, then deleted; when it still holds connections it stays as
// a leaving server (see above) and the retry goes on in the background.
func (p *proxy) retire(id string, s backend) error {
	be := leaveKey(id, s.Name)
	if err := p.rc.runOK("set server "+be+" state maint", ""); err != nil {
		return err
	}
	// A few quick tries first: most requests end at once.
	if err := delServer(p.rc, be); err == nil {
		return nil
	}
	if _, ok := p.leave[be]; !ok && len(p.leave) >= leaveMax {
		return errNeedReload
	}
	if p.leave == nil {
		p.leave = map[string]leavingServer{}
	}
	p.leave[be] = leavingServer{addr: s.Addr, weight: s.Weight, since: time.Now()}
	p.armLeave()
	return nil
}

// reviveLeaving handles a server that comes back in a table while it is still
// leaving: it is made ready again at its address. It reports whether the server
// was leaving. A different address cannot be changed over the socket here.
func (p *proxy) reviveLeaving(id string, s backend) (bool, error) {
	be := leaveKey(id, s.Name)
	l, ok := p.leave[be]
	if !ok {
		return false, nil
	}
	if l.addr != s.Addr {
		return true, errNeedReload
	}
	if l.weight != s.Weight {
		if err := p.rc.runOK(setWeightCmd(id, s), ""); err != nil {
			return true, err
		}
	}
	if err := p.rc.runOK("set server "+be+" state ready", ""); err != nil {
		return true, err
	}
	delete(p.leave, be)
	return true, nil
}

// leavingIn reports whether a server of the route is still leaving.
func (p *proxy) leavingIn(id string) bool {
	prefix := "r_" + id + "/"
	for k := range p.leave {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

// retryLeaving asks HAProxy again to delete each leaving server. A refusal
// keeps it; an error of the socket is not told apart, because the push that
// follows meets it as well.
func (p *proxy) retryLeaving() {
	for be := range p.leave {
		if err := p.rc.runOK("del server "+be, "Server deleted."); err == nil {
			delete(p.leave, be)
		}
	}
	p.finishBackends()
}

// leavingTooOld reports whether a server has been leaving longer than
// leaveMaxAge: the push then ends in one reload.
func (p *proxy) leavingTooOld() bool {
	for _, l := range p.leave {
		if time.Since(l.since) > leaveMaxAge {
			return true
		}
	}
	return false
}

// clearLeaving forgets the leaving servers: a new process has none.
func (p *proxy) clearLeaving() {
	p.leave, p.leaveBe = nil, nil
	p.leaveGen++ // a sweep already waiting for op is then void
	if p.leaveTimer != nil {
		p.leaveTimer.Stop()
		p.leaveTimer = nil
	}
}

// armLeave starts the background retry if it is not running. There is no timer
// when nothing is leaving.
func (p *proxy) armLeave() {
	if p.leaveTimer != nil || len(p.leave) == 0 && len(p.leaveBe) == 0 {
		return
	}
	d := leaveEvery
	for _, l := range p.leave {
		if time.Since(l.since) > leaveMaxAge {
			d = max(d, leaveSlowDown)
		}
	}
	gen := p.leaveGen
	p.leaveTimer = time.AfterFunc(d, func() { p.sweepLeaving(gen) })
}

// sweepLeaving is the timer's retry. It takes op, like an apply, so that it
// never talks to the socket in the middle of one.
func (p *proxy) sweepLeaving(gen uint64) {
	p.op.Lock()
	defer p.op.Unlock()
	if gen != p.leaveGen {
		return
	}
	p.leaveTimer = nil
	select {
	case <-p.stop:
		return
	default:
	}
	if p.dead || p.h.current() == nil {
		return
	}
	p.retryLeaving()
	p.armLeave()
}
