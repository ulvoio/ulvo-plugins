//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-3, L5: the guard list of one host at the caps (256 guards of 1,024
// bytes, mixed case): the size of the "<host> !" value, whether the push fits,
// and what a push that does not fit leaves (the old table, whole).
func TestGuardListAtTheCaps(t *testing.T) {
	nginxPaths(t)
	bk := newBackend("a", nil)
	defer bk.srv.Close()
	one := []sdk.ProxyBackend{{Addr: strings.TrimPrefix(bk.srv.URL, "http://"), Weight: 1}}
	build := func(unit string) sdk.ProxyTable {
		routes := []sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", Backends: one},
			{ID: "r-adm", Host: "shop.test", Path: "/admin", Backends: one, Deny: []string{"127.0.0.0/8"}, Guards: true}}
		for i := range 256 {
			p := fmt.Sprintf("/Ab%03d", i) + strings.Repeat(unit, 1024)
			routes = append(routes, sdk.ProxyRoute{ID: fmt.Sprintf("r-%d", i), Host: "shop.test", Path: p[:1024],
				Backends: one, Deny: []string{"127.0.0.0/8"}, Guards: true})
		}
		return testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off", Guarded: true}}, routes)
	}
	r := newRig(t, testTable([]sdk.ProxyHost{{Host: "shop.test", TLS: "off", Guarded: true}},
		[]sdk.ProxyRoute{{ID: "r-0", Host: "shop.test", Path: "/", Backends: one},
			{ID: "r-adm", Host: "shop.test", Path: "/admin", Backends: one, Deny: []string{"127.0.0.0/8"}, Guards: true}}),
		map[string]*testBackend{"a": bk})
	for _, c := range []struct {
		name, unit string
		fits       bool
	}{{"ASCII mixed case", "Xy", true}, {"bytes over 0x7E (escaped as \\u00xx)", "\xc4\xb0", false}} {
		w, _ := splitWanted(t, build(c.unit))
		v := w["routes"]["shop.test !"]
		body, _ := json.Marshal(setBody{Z: "routes", Set: map[string]string{"shop.test !": v}})
		t.Logf("%s: value %d bytes, control body %d bytes (limit 1,048,576)", c.name, len(v), len(body))
		tbl := build(c.unit)
		tbl.Generation = 2
		w, ids := splitWanted(t, tbl)
		before, _, _ := r.zoneUse()
		err := r.p.push(t.Context(), w, ids, 2)
		t.Logf("%s: push error: %v", c.name, err)
		if (err == nil) != c.fits {
			t.Errorf("%s: push error %v, fits %v", c.name, err, c.fits)
		}
		if err != nil {
			if rp := r.do("GET", "/admin", "shop.test", "127.0.0.1", nil, 0); rp.status != 403 {
				t.Errorf("%s: /admin after the refusal: %d, want 403 (the old table)", c.name, rp.status)
			}
			if items, _, _ := r.zoneUse(); items != before {
				t.Errorf("%s: the zone holds %d routes after the refusal, want %d (the old table)", c.name, items, before)
			}
		}
	}
}
