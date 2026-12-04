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

const (
	mapBatch      = 200  // entries of one `add map` payload
	mapBatchBytes = 3500 // bytes of one payload, under the smallest buffer
)

// setWeightCmd is the runtime command that sets a server's weight.
func setWeightCmd(id string, s backend) string {
	return fmt.Sprintf("set server %s weight %d", leaveKey(id, s.Name), s.Weight)
}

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
		// A route that left with a request in flight is still there as a backend
		// (leaving.go) and is simply taken back: no add, no publish.
		returning := !existed && p.leaveBe[id]
		if returning {
			delete(p.leaveBe, id)
		} else if !existed {
			if err := rc.runOK("add backend r_"+id+" from routes", "New backend registered."); err != nil {
				return err
			}
		}
		oldSrv := map[string]int{}
		for _, s := range or.Backends {
			oldSrv[s.Name] = s.Weight
		}
		for _, s := range nr.Backends {
			if was, ok := oldSrv[s.Name]; ok {
				// A weight takes effect at once, with no reload, and no
				// connection that is open is touched.
				if was != s.Weight {
					if err := rc.runOK(setWeightCmd(id, s), ""); err != nil {
						return err
					}
				}
				continue
			}
			// Back while still leaving: it still exists in the process.
			if was, err := p.reviveLeaving(id, s); was {
				if err != nil {
					return err
				}
				continue
			}
			if err := rc.runOK("add server r_"+id+"/"+s.Name+" "+s.Addr+weightArg(s.Weight), "New server registered."); err != nil {
				return err
			}
			if err := rc.runOK("set server r_"+id+"/"+s.Name+" state ready", ""); err != nil {
				return err
			}
		}
		if !existed && !returning {
			if err := rc.runOK("publish backend r_"+id, "Backend published."); err != nil {
				return err
			}
		}
	}
	if err := p.pushMaps(have.maps, want.maps); err != nil {
		return err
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
			if err := p.retireBackend(id); err != nil {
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

// pushMaps commits the maps in the three steps described at perIDMaps
// (conf.go): union of both tables, routing maps final, per-id maps final. A map
// that is already what the step wants is not touched, so an addition costs what
// it did before, and a removal too; a change of both costs a map twice.
func (p *proxy) pushMaps(have, want map[string]string) error {
	union := make(map[string]string, len(mapNames))
	loaded := make(map[string]string, len(mapNames))
	for _, n := range mapNames {
		union[n] = unionMap(n, have[n], want[n])
		loaded[n] = have[n]
	}
	step := func(names []string, target map[string]string) error {
		for _, n := range names {
			if sameLines(loaded[n], target[n]) {
				continue
			}
			if err := p.pushMap(n, target[n]); err != nil {
				return err
			}
			loaded[n] = target[n]
		}
		return nil
	}
	for _, s := range []struct {
		names  []string
		target map[string]string
	}{{perIDMaps, union}, {routingAdd, union}, {routingDrop, want}, {perIDMaps, want}} {
		if err := step(s.names, s.target); err != nil {
			return err
		}
	}
	return nil
}

// hostFlags is the order of the flags of a line of the hosts map.
const hostFlags = "xrhtgecblo"

// unionMap is the content of a map while a change is half made: every line of
// the old content, with the line of the new content where both have the key,
// and every line of the new content. A line is "KEY VALUE" (no blank in a key,
// pushMap and maps() hold to it). In hosts the flags of both are merged: a flag
// of either table stays until the end (a guard or a redirect that only the old
// table has is a stricter state, and one that only the new table has is too).
func unionMap(name, oldText, newText string) string {
	if oldText == newText || oldText == "" {
		return newText
	}
	if newText == "" {
		return oldText
	}
	cut := func(s string) (keys []string, vals map[string]string) {
		vals = map[string]string{}
		for _, ln := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
			k, v, _ := strings.Cut(ln, " ")
			if _, dup := vals[k]; !dup {
				keys = append(keys, k)
			}
			vals[k] = v
		}
		return keys, vals
	}
	nk, nv := cut(newText)
	okeys, ov := cut(oldText)
	var b strings.Builder
	for _, k := range okeys {
		v, both := nv[k]
		if !both {
			v = ov[k]
		} else if name == "hosts" {
			v = mergeFlags(ov[k], v)
		}
		b.WriteString(k + " " + v + "\n")
	}
	for _, k := range nk {
		if _, both := ov[k]; !both {
			b.WriteString(k + " " + nv[k] + "\n")
		}
	}
	return b.String()
}

// sameLines reports whether two map contents hold the same lines: the order of
// the lines of a map does not matter (keys are unique; the prefix map picks the
// longest prefix by itself), so a union written in another order is not pushed
// again as the final form.
func sameLines(a, b string) bool {
	if a == b {
		return true
	}
	la, lb := strings.Split(a, "\n"), strings.Split(b, "\n")
	if len(la) != len(lb) {
		return false
	}
	seen := make(map[string]int, len(la))
	for _, l := range la {
		seen[l]++
	}
	for _, l := range lb {
		if seen[l]--; seen[l] < 0 {
			return false
		}
	}
	return true
}

func mergeFlags(a, b string) string {
	var out strings.Builder
	for _, c := range hostFlags {
		if strings.ContainsRune(a, c) || strings.ContainsRune(b, c) {
			out.WriteRune(c)
		}
	}
	return out.String()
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
		// A payload must fit one buffer (tune.bufsize is at least 16,384): a
		// batch stops at mapBatchBytes, and a longer line (a rule record, at
		// most header_bytes+512) goes alone.
		n, size := 0, 0
		for n < len(lines) && n < mapBatch && (n == 0 || size+len(lines[n])+1 <= mapBatchBytes) {
			size += len(lines[n]) + 1
			n++
		}
		if _, err := p.rc.run("add map @"+ver+" "+path, strings.Join(lines[:n], "\n"), ""); err != nil {
			return err
		}
		lines = lines[n:]
	}
	_, err = p.rc.run("commit map @"+ver+" "+path, "", "")
	return err
}
