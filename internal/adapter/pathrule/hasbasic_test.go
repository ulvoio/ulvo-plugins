package pathrule

import "testing"

// HasBasic reads every element of a comma-joined Authorization value.
func TestHasBasic(t *testing.T) {
	for in, want := range map[string]bool{
		"":                           false,
		"Bearer tok":                 false,
		"Basic dGVzdDp0ZXN0":         true,
		"basic x":                    true,
		"  BASIC":                    true,
		"Bearer tok, Basic dGVzdA==": true,
		"Bearer tok,Basic x":         true,
		"Digest a=b, Bearer t":       false,
		`Digest a="x, Basic y"`:      false, // inside a quoted string
		"Bearer a, Bearer b":         false,
		"Basicx y":                   false,
	} {
		if got := HasBasic(in); got != want {
			t.Errorf("HasBasic(%q) = %v, want %v", in, got, want)
		}
	}
}
