package main

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
)

// foldBytes of route.js is held to pathrule.Fold on the bytes of the vectors,
// on every byte value, and on generated strings built from the fold's own
// sequences (round 15f-3). njs strings hold one character per byte, so a
// language casing would change bytes C0-DE: the byte DF and C3 84 must stay.
func TestNJSFoldEqualsPathrule(t *testing.T) {
	v := loadVectors(t)
	in := []string{"", "/ADMIN", "/stra\xdfe", "/STRA\xdfE", "/\xc3\x84", "/\xc3\xa4", "/adm\xc4\xb0n", "/adm\xc4\xb1n",
		"/\xc5\xbf", "/\xe2\x84\xaa", "/\xe2\x84", "/\xc4", "/\xc5", "/\xe2", "/\xc4\xb0", "/\xc4\xb2", "/\xe2\x84\xab"}
	for b := range 256 {
		in = append(in, string([]byte{'/', byte(b), 'A', byte(b)}), string([]byte{byte(b)}))
	}
	for _, c := range v.Case {
		in = append(in, c.Key)
		for _, g := range c.Guards {
			in = append(in, g.Path)
		}
	}
	for _, q := range v.Requests {
		if q.Group == "rules3_case" {
			in = append(in, q.Raw)
		}
	}
	rng := rand.New(rand.NewSource(15))
	pieces := []string{"A", "z", "Q", "/", "\xc4", "\xb0", "\xb1", "\xc5", "\xbf", "\xe2", "\x84", "\xaa", "\xdf", "\xc3", "i", "K"}
	for range 3000 {
		s := ""
		for k := rng.Intn(10); k >= 0; k-- {
			s += pieces[rng.Intn(len(pieces))]
		}
		in = append(in, s)
	}
	var ops []njsOp
	for _, s := range in {
		ops = append(ops, njsOp{"op": "fold", "raw": hx(s)})
	}
	out := runNJS(t, ops)
	for i, s := range in {
		if want := fmt.Sprintf("%q", hx(pathrule.Fold(s))); string(out[i]) != want {
			t.Errorf("foldBytes(%q): njs %s, want %s", s, out[i], want)
		}
	}
}

// Round 15f-3, L2: a host whose record has guards (gd) but whose list "<host> !"
// is missing or does not parse is shadowed (400), never "not shadowed".
func TestNJSCaseShadowedFailsClosed(t *testing.T) {
	out := runNJS(t, []njsOp{
		{"op": "shadow", "list": nil},
		{"op": "shadow", "list": "not json"},
		{"op": "shadow", "list": "{}"},
		{"op": "shadow", "list": `[["/admin","",0]]`},
		{"op": "shadow", "list": "[]"},
	})
	for i, want := range []string{"true", "true", "true", "false", "false"} {
		if string(out[i]) != want {
			t.Errorf("case %d: caseShadowed %s, want %s", i, out[i], want)
		}
	}
}
