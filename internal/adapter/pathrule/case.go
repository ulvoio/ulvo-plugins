package pathrule

// Round 15f-3: a guarded path in another case. Paths are matched by their
// exact letters; a guard on "/admin" does not cover "/ADMIN", which an
// application that ignores case serves as "/admin". On a guarded host the
// proxy therefore refuses (400) a request that a guarding route covers only
// when the paths are folded (see [Fold]) and that no route as long as that
// guard matches as written. This file is the one definition of the test; the
// plugins' copy is byte for byte the same.

// GuardPath is the path of a route that guards, in table form ("" is the
// root). Which routes guard is decided by the core, from the rule before any
// closing, and sent as routes[].guards: a route guards when ITS OWN rule sets
// an address rule, a password, a fixed status or redirect, a rate or
// max_requests (a value that sets one, not one that ends an inherited one). A
// route that only inherits a guard does not carry the flag, because the route
// it inherits from covers every path below it. A plugin derives nothing.
type GuardPath struct {
	Path  string `json:"path"`
	Exact bool   `json:"exact,omitempty"`
}

// Fold returns s as it is compared when case is ignored: A-Z in lower case,
// and the byte sequences C4 B0 (U+0130) and C4 B1 (U+0131) as "i", C5 BF
// (U+017F) as "s" and E2 84 AA (U+212A) as "k" (the letters whose case
// mapping in some languages gives an ASCII letter); every other byte as it is.
// It works on bytes, never on a language's own casing: "\xdf" is not folded.
// The result may be shorter than s.
func Fold(s string) string {
	need := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' || c == 0xC4 || c == 0xC5 || c == 0xE2 {
			need = true
			break
		}
	}
	if !need {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b = append(b, c+'a'-'A')
		case c == 0xC4 && i+1 < len(s) && (s[i+1] == 0xB0 || s[i+1] == 0xB1):
			b = append(b, 'i')
			i++
		case c == 0xC5 && i+1 < len(s) && s[i+1] == 0xBF:
			b = append(b, 's')
			i++
		case c == 0xE2 && i+2 < len(s) && s[i+1] == 0x84 && s[i+2] == 0xAA:
			b = append(b, 'k')
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// CaseShadowed reports whether a request is refused for its case: it returns
// the first guard of the list (in the list's order) whose written path is
// longer than matchedLen, that does not cover key as written, and that covers
// it when both are folded. key is [Key] of the cleaned path; matchedLen is the
// length of the written path of the route that matches as written, and -1
// when none does (so a guard on a host with no root route still refuses).
func CaseShadowed(guards []GuardPath, key string, matchedLen int) (GuardPath, bool) {
	folded := ""
	done := false
	for _, g := range guards {
		if len(g.Path) <= matchedLen || Covers(g.Path, g.Exact, key) {
			continue
		}
		if !done {
			folded, done = Fold(key), true
		}
		if Covers(Fold(g.Path), g.Exact, folded) {
			return g, true
		}
	}
	return GuardPath{}, false
}
