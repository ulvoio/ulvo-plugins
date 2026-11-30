package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// errNeedReload says that a change cannot be made over the runtime socket.
var errNeedReload = errors.New("the change needs a reload")

// snapshot is what a running HAProxy holds: the checked table and the text of
// its maps (the files were written from the same values).
type snapshot struct {
	m    *model
	maps map[string]string
	head string
}

const mapBatch = 200 // entries of one `add map` payload

// pushRuntime brings the process from have to want with no reload: the
// certificates first, then backends and servers, then the maps (one version
// each), and last what left. The files are already written; an error here
// ends in one reload from them (the caller).
func (p *proxy) pushRuntime(have, want snapshot) error {
	rc := p.rc
	// S2: the socket must be the one of the child started last.
	if cur := p.h.current(); cur == nil {
		return errors.New("haproxy is not running")
	} else if pid, err := rc.pid(); err != nil || pid != cur.pid {
		return errors.New("the runtime socket is not the current process's")
	}
	// Servers that left earlier and held connections: try to delete them now.
	p.retryLeaving()
	if p.leavingTooOld() {
		return errNeedReload
	}
	hc, wc := have.m.certHosts(), want.m.certHosts()
	for _, id := range slices.Sorted(maps.Keys(wc)) {
		if old, ok := hc[id]; ok {
			if !slices.Equal(old, wc[id]) {
				return errNeedReload // the SNI filters of a loaded certificate changed
			}
			continue
		}
		if err := p.addCert(id, wc[id]); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(want.m.Routes)) {
		nr := want.m.Routes[id]
		or, existed := have.m.Routes[id]
		if !existed {
			if err := rc.runOK("add backend r_"+id+" from routes", "New backend registered."); err != nil {
				return err
			}
		}
		oldSrv := map[string]bool{}
		for _, s := range or.Backends {
			oldSrv[s.Name] = true
		}
		for _, s := range nr.Backends {
			if oldSrv[s.Name] {
				continue
			}
			// Back while still leaving: it still exists in the process.
			if was, err := p.reviveLeaving(id, s); was {
				if err != nil {
					return err
				}
				continue
			}
			if err := rc.runOK("add server r_"+id+"/"+s.Name+" "+s.Addr, "New server registered."); err != nil {
				return err
			}
			if err := rc.runOK("set server r_"+id+"/"+s.Name+" state ready", ""); err != nil {
				return err
			}
		}
		if !existed {
			if err := rc.runOK("publish backend r_"+id, "Backend published."); err != nil {
				return err
			}
		}
	}
	for _, name := range mapNames {
		if have.maps[name] == want.maps[name] {
			continue
		}
		if err := p.pushMap(name, want.maps[name]); err != nil {
			return err
		}
	}
	for _, id := range slices.Sorted(maps.Keys(have.m.Routes)) {
		or := have.m.Routes[id]
		nr, kept := want.m.Routes[id]
		keep := map[string]bool{}
		for _, s := range nr.Backends {
			keep[s.Name] = true
		}
		for _, s := range or.Backends {
			if keep[s.Name] {
				continue
			}
			// A server in maintenance takes no new request; the ones in
			// flight are never cut (a download may run for minutes).
			// HAProxy deletes a server only without connections: it stays
			// leaving until then (leaving.go), with no reload.
			if err := p.retire(id, s); err != nil {
				return err
			}
		}
		if !kept {
			// A backend cannot be deleted while a server exists in it: a
			// route that goes away with a leaving server needs a reload.
			if p.leavingIn(id) {
				return errNeedReload
			}
			if err := rc.runOK("unpublish backend r_"+id, "Backend unpublished."); err != nil {
				return err
			}
			if err := rc.runOK("del backend r_"+id, "Backend deleted."); err != nil {
				return err
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(hc)) {
		if _, ok := wc[id]; ok {
			continue
		}
		path := p.l.pem(id)
		if err := rc.runOK("del ssl crt-list "+p.l.crtList()+" "+path, "Entry"); err != nil {
			return err
		}
		if err := rc.runOK("del ssl cert "+path, "Certificate"); err != nil {
			return err
		}
	}
	return nil
}

// delTries and delWait bound the wait for a removed server's last requests.
const delTries = 5

var delWait = 100 * time.Millisecond

// delServer deletes a server that is in maintenance. While it still holds
// connections HAProxy refuses; after delTries the answer is errNeedReload.
func delServer(rc rtClient, be string) error {
	for i := 0; ; i++ {
		if err := rc.runOK("del server "+be, "Server deleted."); err == nil {
			return nil
		}
		if i == delTries-1 {
			return errNeedReload
		}
		time.Sleep(delWait)
	}
}

func (r rtClient) runOK(cmd, want string) error {
	_, err := r.run(cmd, "", want)
	return err
}

// addCert loads a certificate whose PEM file is already written (and was
// re-encoded by cleanPEM) and puts it in crt.list with its hosts as SNI filters.
func (p *proxy) addCert(id string, hosts []string) error {
	path := p.l.pem(id)
	pemText, err := readFile(path)
	if err != nil {
		return err
	}
	for _, c := range []struct{ cmd, payload, want string }{
		{"new ssl cert " + path, "", "New empty certificate store"},
		{"set ssl cert " + path, pemText, "Transaction created"},
		{"commit ssl cert " + path, "", "Committing"},
	} {
		if _, err := p.rc.run(c.cmd, c.payload, c.want); err != nil {
			return err
		}
	}
	reply, err := p.rc.run("add ssl crt-list "+p.l.crtList(), path+" "+strings.Join(hosts, " "), "Inserting")
	if err != nil || !strings.Contains(reply, "Success!") {
		return fmt.Errorf("runtime add ssl crt-list: not done")
	}
	return nil
}

// pushMap replaces the content of a map file in memory as one version.
func (p *proxy) pushMap(name, content string) error {
	path := p.l.mapPath(name)
	reply, err := p.rc.run("prepare map "+path, "", "New version created: ")
	if err != nil {
		return err
	}
	ver := strings.TrimSpace(strings.TrimPrefix(reply, "New version created: "))
	if n, err := strconv.Atoi(ver); err != nil || n < 1 {
		return errors.New("runtime prepare map: no version number")
	}
	lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
	if content == "" {
		lines = nil
	}
	for len(lines) > 0 {
		n := min(len(lines), mapBatch)
		if _, err := p.rc.run("add map @"+ver+" "+path, strings.Join(lines[:n], "\n"), ""); err != nil {
			return err
		}
		lines = lines[n:]
	}
	_, err = p.rc.run("commit map @"+ver+" "+path, "", "")
	return err
}
