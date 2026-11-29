package main

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

const batchBytes = 200 << 10

// push makes nginx's dictionaries hold w: certificates first (fetched by ID,
// the key never kept here), then hosts and routes, then the generation, then
// what is no longer wanted. Only differences are sent. Called with p.mu held.
func (p *proxy) push(ctx context.Context, w state, ids []string, gen uint64) error {
	n := p.n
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
	for _, z := range []string{"hosts", "routes"} {
		if err := p.setZone(z, w[z]); err != nil {
			return err
		}
	}
	if err := n.post(setBody{Z: "hosts", Set: map[string]string{" gen": strconv.FormatUint(gen, 10)}}); err != nil {
		return err
	}
	for _, z := range []string{"routes", "hosts"} {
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

func (p *proxy) setZone(z string, want map[string]string) error {
	batch, size := map[string]string{}, 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := p.n.post(setBody{Z: z, Set: batch}); err != nil {
			return err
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
		if err := p.n.post(setBody{Z: z, Del: del[:k]}); err != nil {
			return err
		}
		for _, d := range del[:k] {
			delete(p.have[z], d)
		}
		del = del[k:]
	}
	return nil
}
