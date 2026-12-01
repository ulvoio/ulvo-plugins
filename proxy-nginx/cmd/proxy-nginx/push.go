package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

const batchBytes = 200 << 10

// ctlAPI is the control socket as push uses it; a test puts its own in
// proxy.ctl.
type ctlAPI interface {
	post(setBody) error
	get(path string) ([]byte, error)
}

func (p *proxy) api() ctlAPI {
	if p.ctl != nil {
		return p.ctl
	}
	return p.n
}

// undoEntry is what one key held before this push set it.
type undoEntry struct {
	z, k, old string
	had       bool
}

// push makes nginx's dictionaries hold w: certificates first (fetched by ID,
// the key never kept here), then routes, then hosts, then the generation, then
// what is no longer wanted. Only differences are sent. Called with p.mu held.
//
// The order is the guarantee that a change never opens a path (round 15f-1,
// M5): a request is answered from the keys that exist at that instant, and the
// host record carries what decides which keys are read (the flag of exact
// routes, the depth of the walk, guarded). Every key of the new table is
// written before the host record changes, and nothing of the old table is
// deleted before both are done, so a request sees the old table whole (the
// new routes are not read yet), then at most the new routes beside the old
// host record, which answer as the new table does or as the old one did, and
// then the new table. A route record is replaced in one call, so no request
// sees half of it, and a call is one step of njs, which does not yield.
//
// A zone that is full (round 15f-1, S7): the new table's size is checked
// against the free space of nginx before the first write (nothing has changed
// if it is refused), and a write that fails all the same is undone (the keys
// this push added are deleted, the ones it changed are set back), so the old
// table stays whole in both cases.
func (p *proxy) push(ctx context.Context, w state, ids []string, gen uint64) error {
	n := p.api()
	wantCerts := map[string]bool{}
	for _, id := range ids {
		for _, ext := range []string{".crt", ".key"} {
			wantCerts[id+ext] = true
		}
		if _, ok := p.have["certs"][id+".crt"]; ok {
			continue
		}
		c, err := p.cli.ProxyCertificate(ctx, id)
		if err != nil {
			return fmt.Errorf("certificate %s: %w", id, err)
		}
		if err := n.post(setBody{Z: "certs", Set: map[string]string{id + ".crt": c.ChainPEM, id + ".key": c.PrivateKeyPEM}}); err != nil {
			return err
		}
		p.have["certs"][id+".crt"], p.have["certs"][id+".key"] = "1", "1"
	}
	if err := p.preflight(w); err != nil {
		return err
	}
	// The passwords come before the routes that name them (a route whose record
	// is not there answers 503, never passes) and go after them. A record that
	// cannot be written is deleted: its routes close, and the old password is
	// never in force beside a new one that did not fit.
	if err := p.pushAuth(w["auth"]); err != nil {
		return err
	}
	var undo []undoEntry
	for _, z := range []string{"routes", "hosts"} {
		if err := p.setZone(z, w[z], &undo); err != nil {
			return p.rollback(err, undo)
		}
	}
	if err := n.post(setBody{Z: "hosts", Set: map[string]string{" gen": strconv.FormatUint(gen, 10)}}); err != nil {
		return p.rollback(err, undo)
	}
	for _, z := range []string{"routes", "hosts", "auth"} {
		if err := p.delZone(z, w[z]); err != nil {
			return err
		}
	}
	var gone []string
	for k := range p.have["certs"] {
		if !wantCerts[k] {
			gone = append(gone, k)
		}
	}
	if len(gone) > 0 {
		if err := n.post(setBody{Z: "certs", Del: gone}); err != nil {
			return err
		}
		for _, k := range gone {
			delete(p.have["certs"], k)
		}
	}
	return nil
}

// pushAuth writes the changed password records, one call each (a record is
// replaced in one write, so no request sees half of it, and a failure is known
// for its record). A record that cannot be written is deleted, so that the
// routes naming it answer 503; its id is kept in p.authFailed for the answer
// (refused, "auth record not written"). When even the delete fails the push
// fails, and the old table stays what the core sees.
func (p *proxy) pushAuth(want map[string]string) error {
	p.authFailed = nil
	n := p.api()
	asked, failAll := false, false
	for _, id := range slices.Sorted(maps.Keys(want)) {
		if old, ok := p.have["auth"][id]; ok && old == want[id] {
			continue
		}
		if !asked {
			asked, failAll = true, p.failAuthRound()
		}
		var err error
		if failAll {
			err = errors.New("the write of the record failed (test build)")
		} else {
			err = n.post(setBody{Z: "auth", Set: map[string]string{id: want[id]}})
		}
		if err != nil {
			if derr := n.post(setBody{Z: "auth", Del: []string{id}}); derr != nil {
				return fmt.Errorf("the password record %s could not be written or removed", id)
			}
			delete(p.have["auth"], id)
			p.authFailed = append(p.authFailed, id)
			continue
		}
		p.have["auth"][id] = want[id]
	}
	return nil
}

// nodeOverhead is what a dictionary entry costs beside its key and value (the
// tree node and the lengths); the slab allocator then rounds the whole to a
// power of two up to 2 KiB and to whole pages above (TestRoutesZoneAtEveryCap
// holds the estimate to the measured use of the real zone).
const nodeOverhead = 96

func entryCost(k, v string) int {
	n := nodeOverhead + len(k) + len(v)
	if n > 2048 {
		return (n + 4095) &^ 4095
	}
	c := 8
	for c < n {
		c <<= 1
	}
	return c
}

// addedCost is the bytes the entries of want that the zone does not hold as they
// are would take, replaced values counted whole (the old one is freed only
// when the new one is stored).
func (p *proxy) addedCost(z string, want map[string]string) int {
	add := 0
	for k, v := range want {
		if old, ok := p.have[z][k]; !ok || old != v {
			add += entryCost(k, v)
		}
	}
	return add + add/8 // the allocator's own page records: measured at 3% over the rounding
}

// preflight refuses a table that does not fit the free space of the routes
// and hosts zones, before anything is written. nginx's figure is its free
// pages only (a lower bound of what the allocator can still give), so it
// refuses only a table that is near the brim of a zone sized to hold ten times
// what the core lets through.
func (p *proxy) preflight(w state) error {
	b, err := p.api().get("/zones")
	if err != nil {
		return fmt.Errorf("zones: %w", err)
	}
	var z map[string]struct {
		Free int `json:"free"`
	}
	if err := json.Unmarshal(b, &z); err != nil {
		return fmt.Errorf("zones: %w", err)
	}
	for _, name := range []string{"routes", "hosts"} {
		if need, free := p.addedCost(name, w[name]), z[name].Free; need > free {
			return fmt.Errorf("the %s zone of nginx is too small for this table: it needs about %d more bytes and %d are free; the table was not applied and the old one is still served", name, need, free)
		}
	}
	return nil
}

// rollback sets the keys this push changed back (the ones it added are
// deleted first, which makes room for the old values) and returns err; when
// the undo fails as well it says so.
func (p *proxy) rollback(err error, undo []undoEntry) error {
	if len(undo) == 0 {
		return err
	}
	n := p.api()
	byZone := map[string]struct {
		del []string
		set map[string]string
	}{}
	for _, u := range undo {
		e := byZone[u.z]
		if e.set == nil {
			e.set = map[string]string{}
		}
		if u.had {
			if _, again := e.set[u.k]; !again { // the first old value of a key is the one that counts
				e.set[u.k] = u.old
			}
		} else {
			e.del = append(e.del, u.k)
		}
		byZone[u.z] = e
	}
	for _, z := range []string{"routes", "hosts"} {
		e := byZone[z]
		for len(e.del) > 0 {
			k := min(len(e.del), 2000)
			if derr := n.post(setBody{Z: z, Del: e.del[:k]}); derr != nil {
				return fmt.Errorf("%w (and the table could not be put back: %v)", err, derr)
			}
			for _, d := range e.del[:k] {
				delete(p.have[z], d)
			}
			e.del = e.del[k:]
		}
	}
	for _, z := range []string{"routes", "hosts"} {
		for _, k := range slices.Sorted(maps.Keys(byZone[z].set)) {
			if derr := n.post(setBody{Z: z, Set: map[string]string{k: byZone[z].set[k]}}); derr != nil {
				return fmt.Errorf("%w (and the table could not be put back: %v)", err, derr)
			}
			p.have[z][k] = byZone[z].set[k]
		}
	}
	return err
}

func (p *proxy) setZone(z string, want map[string]string, undo *[]undoEntry) error {
	batch, size := map[string]string{}, 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		// what the keys hold now, kept before the call: the call may fail half way
		for k := range batch {
			old, had := p.have[z][k]
			*undo = append(*undo, undoEntry{z, k, old, had})
		}
		if err := p.api().post(setBody{Z: z, Set: batch}); err != nil {
			return err // part of the batch may be in: the undo covers every key of it
		}
		maps.Copy(p.have[z], batch)
		batch, size = map[string]string{}, 0
		return nil
	}
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if old, ok := p.have[z][k]; ok && old == want[k] {
			continue
		}
		batch[k] = want[k]
		if size += len(k) + len(want[k]) + 8; size > batchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

func (p *proxy) delZone(z string, want map[string]string) error {
	var del []string
	for k := range p.have[z] {
		if _, ok := want[k]; !ok {
			del = append(del, k)
		}
	}
	for len(del) > 0 {
		k := min(len(del), 2000)
		if err := p.api().post(setBody{Z: z, Del: del[:k]}); err != nil {
			return err
		}
		for _, d := range del[:k] {
			delete(p.have[z], d)
		}
		del = del[k:]
	}
	return nil
}
