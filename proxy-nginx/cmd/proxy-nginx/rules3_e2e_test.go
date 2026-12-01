//go:build linux

package main

import (
	"testing"
)

// TestVectorsCaseGroup runs every request of the group rules3_case (round
// 15f-3: a guarded path in another case) through the real nginx. The vectors
// say scheme https; the rig has no certificate, so the tables go in with TLS
// off and the requests on the plain port, which changes nothing in the check.
func TestVectorsCaseGroup(t *testing.T) {
	nginxPaths(t)
	v := loadVectors(t)
	backends := map[string]*testBackend{}
	for _, l := range []string{"a", "b", "c", "d", "e", "f"} {
		backends[l] = newBackend(l, nil)
		t.Cleanup(backends[l].srv.Close)
	}
	rigs := map[string]*rig{}
	ran := 0
	for _, q := range v.Requests {
		if q.Group != "rules3_case" {
			continue
		}
		r := rigs[q.Table]
		if r == nil {
			r = newRig(t, vectorTable(t, v.Tables[q.Table], backends, true), backends)
			rigs[q.Table] = r
		}
		t.Run(q.Name, func(t *testing.T) {
			r.t = t
			before := map[string]int{}
			for l, b := range backends {
				before[l] = b.count()
			}
			rp := r.do(q.Method, q.Raw, q.Host, q.Peer, q.Headers, q.BodyBytes)
			reached := ""
			for l, b := range backends {
				if b.count() > before[l] {
					reached = l
				}
			}
			w := q.Want
			if rp.status != w.Status {
				t.Errorf("status %d, want %d", rp.status, w.Status)
			}
			if reached != w.Backend {
				t.Errorf("backend %q, want %q", reached, w.Backend)
			}
			if reached != "" && backends[reached].lastURI() != w.Upstream {
				t.Errorf("backend saw %q, want %q", backends[reached].lastURI(), w.Upstream)
			}
			id, reason := "", ""
			if rp.line != nil {
				id, _ = rp.line["id"].(string)
				reason, _ = rp.line["n"].(string)
			} else {
				t.Errorf("no access line")
			}
			if id != w.Route {
				t.Errorf("route %q, want %q", id, w.Route)
			}
			if reason != w.Reason {
				t.Errorf("reason %q, want %q", reason, w.Reason)
			}
		})
		ran++
	}
	if ran == 0 {
		t.Fatal("the vectors have no rules3_case request")
	}
	t.Logf("%d requests of rules3_case ran", ran)
}
