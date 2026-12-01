package pathrule

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCoversAndKey(t *testing.T) {
	cases := []struct {
		route string
		exact bool
		path  string // a cleaned path
		want  bool
	}{
		{"", false, "/", true},
		{"", false, "/x/y", true},
		{"", true, "/", true},
		{"", true, "/x", false},
		{"/admin", false, "/admin", true},
		{"/admin", false, "/admin/", true},
		{"/admin", false, "/admin/x", true},
		{"/admin", false, "/adminx", false},
		{"/admin", false, "/ADMIN", false},
		{"/admin", false, "/", false},
		{"/admin", true, "/admin", true},
		{"/admin", true, "/admin/", true},
		{"/admin", true, "/admin/x", false},
		{"/admin", true, "/adminx", false},
	}
	for _, c := range cases {
		if got := Covers(c.route, c.exact, Key(c.path)); got != c.want {
			t.Errorf("Covers(%q, exact %v, %q) = %v", c.route, c.exact, c.path, got)
		}
	}
	if Key("/") != "" || Key("/a/") != "/a" || Key("/a") != "/a" || Key("") != "" {
		t.Error("Key")
	}
}

// Every string of up to five symbols from an alphabet of the troublesome
// bytes: Ambiguous and CleanPath agree on what a plain spelling is.
func TestAmbiguousAndCleanPathOverAnAlphabet(t *testing.T) {
	alphabet := []string{"/", ".", "%", "2", "f", "e", "5", "c", "a", ";", `\`, "0"}
	var rec func(prefix string, n int)
	count := 0
	rec = func(prefix string, n int) {
		raw := "/" + prefix
		count++
		clean, ok := CleanPath(raw)
		amb := Ambiguous(raw)
		if ok {
			if strings.Contains(clean, "//") || strings.Contains(clean, "\x00") || (clean[0] != '/') {
				t.Fatalf("%q: clean %q is not clean", raw, clean)
			}
			if !amb {
				// A plain spelling has the segments it shows: no escape made or
				// removed a slash, no dot segment was resolved.
				if strings.Count(strings.TrimSuffix(raw, "/"), "/") != strings.Count(strings.TrimSuffix(clean, "/"), "/") {
					t.Fatalf("%q: not ambiguous but %q has other segments", raw, clean)
				}
				if strings.Contains(raw, "%") && strings.ContainsAny(clean, `;\`) {
					t.Fatalf("%q: not ambiguous but decodes to %q", raw, clean)
				}
			}
		} else if !amb && !strings.HasPrefix(raw, "/") {
			t.Fatalf("%q: invalid and not ambiguous", raw)
		}
		// Re-cleaning a clean path changes nothing (the escapes are gone, but a
		// decoded "%" may start a new one, so only paths without "%").
		if ok && !strings.Contains(clean, "%") {
			if again, ok2 := CleanPath(clean); !ok2 || again != clean {
				t.Fatalf("%q: clean %q is not stable (%q, %v)", raw, clean, again, ok2)
			}
		}
		if n == 0 {
			return
		}
		for _, a := range alphabet {
			rec(prefix+a, n-1)
		}
	}
	rec("", 5)
	if count < 200000 {
		t.Fatalf("only %d strings", count)
	}
}

func TestEncodePathNeverLeaksControlBytes(t *testing.T) {
	for _, in := range []string{"", "/", "//", "///x", "/a b", "/a\r\nb", "/\\x", "/\\\\x", "/é", "/%", "x", "/a\x00b", "/;x", "/a?b#c"} {
		out := EncodePath(in)
		if out == "" || out[0] != '/' || strings.HasPrefix(out, "//") || strings.HasPrefix(out, `/\`) ||
			strings.ContainsAny(out, "\r\n \\") {
			t.Errorf("EncodePath(%q) = %q", in, out)
		}
	}
	if got := EncodePath("/a b/é~-_.x"); got != "/a%20b/%C3%A9~-_.x" {
		t.Errorf("got %q", got)
	}
}

func TestUpstreamAndLocationNeverBeginWithTwoSlashes(t *testing.T) {
	for _, clean := range []string{"/old", "/old/", "/old/x", `/old/\evil.com`, "/old/\r\nSet-Cookie: x"} {
		for _, to := range []string{"/", "/new", "/new/"} {
			loc := Location(Answer{Status: 302, Location: to, KeepPath: true}, "/old", clean, "")
			if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.HasPrefix(loc, `/\`) || strings.ContainsAny(loc, "\r\n \\") {
				t.Errorf("Location(%q, %q) = %q", to, clean, loc)
			}
		}
		for _, rw := range []string{"/", "/bubu"} {
			up := Upstream("/old", rw, clean, "q=1")
			if up == "" || up[0] != '/' || strings.HasPrefix(up, "//") || strings.ContainsAny(up, "\r\n \\") {
				t.Errorf("Upstream(%q, %q) = %q", rw, clean, up)
			}
		}
	}
}

func TestHostKeyIsStable(t *testing.T) {
	for _, in := range []string{"Shop.Test.:443", "shop.test", "SHOP.TEST."} {
		k, ok := HostKey(in)
		if !ok || k != "shop.test" {
			t.Errorf("HostKey(%q) = %q, %v", in, k, ok)
		}
		if again, ok := HostKey(k); !ok || again != k {
			t.Errorf("HostKey is not idempotent for %q", k)
		}
	}
}

func TestCheckPath(t *testing.T) {
	for in, want := range map[string]string{"/": "", "/admin": "/admin", "/a/b-c/d_e/f.g/h~i": "/a/b-c/d_e/f.g/h~i", "/.well-known/other": "/.well-known/other", "/.podosx": "/.podosx"} {
		if got, err := CheckPath(in); err != nil || got != want {
			t.Errorf("CheckPath(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "admin", "/admin/", "//", "/a//b", "/a/./b", "/a/../b", "/a%20b", "/a b", "/a\\b", "/é", "/a?b", "/a;b",
		"/.podos-act", "/.podos-tier/x", "/.podos-", "/.well-known/acme-challenge", "/.well-known/acme-challenge/x", "/" + strings.Repeat("a", 1024)} {
		if got, err := CheckPath(in); err == nil {
			t.Errorf("CheckPath(%q) = %q, want an error", in, got)
		}
	}
	if _, err := CheckPath("/" + strings.Repeat("a", 1023)); err != nil {
		t.Errorf("1,024 bytes: %v", err)
	}
}

func TestReservedPathIsRefusedInAnyCase(t *testing.T) {
	for _, p := range []string{
		"/.podos-x", "/.PODOS-x", "/.Podos-ui", "/.podos-",
		"/.well-known/acme-challenge", "/.WELL-KNOWN/acme-challenge/tok", "/.well-known/ACME-Challenge",
		"/.well-Known/acme-challenge", // the Kelvin sign folds to "k"
		"/.Podos-İ",
	} {
		if err := ReservedPath(p); err == nil {
			t.Errorf("ReservedPath(%q) = nil, want a refusal", p)
		}
	}
	for _, p := range []string{"/.podo", "/.podosx", "/.well-known", "/.well-known/acme-challengex", "/x/.podos-x", "/PODOS"} {
		if err := ReservedPath(p); err != nil {
			t.Errorf("ReservedPath(%q) = %v, want none", p, err)
		}
	}
	e1, e2 := ReservedPath("/.podos-x"), ReservedPath("/.PODOS-x")
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Errorf("the texts differ: %v / %v", e1, e2)
	}
}

func TestRanges(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.0/24": "203.0.113.0/24", "203.0.113.77/24": "203.0.113.0/24", "198.51.100.7": "198.51.100.7/32",
		"2001:db8::1": "2001:db8::1/128", "2001:db8:1::5/32": "2001:db8::/32",
		"::ffff:10.0.0.1": "10.0.0.1/32", "::ffff:10.0.0.0/104": "10.0.0.0/8", "0.0.0.0/0": "0.0.0.0/0",
	} {
		p, err := ParseRange(in)
		if err != nil || p.String() != want {
			t.Errorf("ParseRange(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"", "x", "10.0.0.0/33", "fe80::1%eth0", "::ffff:10.0.0.0/64", "10.0.0.0/", "/24", "1.2.3", "10.0.0.1 "} {
		if p, err := ParseRange(in); err == nil {
			t.Errorf("ParseRange(%q) = %v, want an error", in, p)
		}
	}
}

func TestAllowed(t *testing.T) {
	r := func(s ...string) []netip.Prefix {
		p, err := ParseRanges(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a := func(s string) netip.Addr { return Peer(netip.MustParseAddr(s)) }
	cases := []struct {
		name       string
		set        bool
		allow, den []netip.Prefix
		peer       string
		want       bool
	}{
		{"no rule", false, nil, nil, "10.0.0.1", true},
		{"in allow", true, r("10.0.0.0/8"), nil, "10.0.0.1", true},
		{"not in allow", true, r("10.0.0.0/8"), nil, "11.0.0.1", false},
		{"empty allow is everyone", true, nil, nil, "11.0.0.1", true},
		{"deny wins over allow", true, r("10.0.0.0/8"), r("10.0.0.1/32"), "10.0.0.1", false},
		{"deny alone", false, nil, r("10.0.0.0/8"), "10.1.1.1", false},
		{"deny alone, other peer", false, nil, r("10.0.0.0/8"), "11.1.1.1", true},
		{"mapped peer against v4 range", true, r("127.0.0.1/32"), nil, "::ffff:127.0.0.1", true},
		{"mapped peer against v4 deny", false, nil, r("127.0.0.1/32"), "::ffff:127.0.0.1", false},
		{"v6 peer against v4 allow", true, r("127.0.0.0/8"), nil, "::1", false},
		{"v6 allow", true, r("::1/128"), nil, "::1", true},
		{"zone is ignored", true, r("fe80::/10"), nil, "fe80::1%eth0", true},
	}
	for _, c := range cases {
		if got := Allowed(c.set, c.allow, c.den, a(c.peer)); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
	if Allowed(true, r("10.0.0.0/8"), nil, netip.Addr{}) {
		t.Error("an invalid peer passed an allow list")
	}
}

// A raw "#" never belongs in a request target; a backend may cut it there.
func TestCleanPathRefusesAFragment(t *testing.T) {
	for _, raw := range []string{"/admin#", "/admin#x", "/x#/../admin", "/#"} {
		if _, ok := CleanPath(raw); ok {
			t.Errorf("CleanPath(%q) is ok", raw)
		}
		if !Ambiguous(raw) {
			t.Errorf("Ambiguous(%q) is false", raw)
		}
	}
	if c, ok := CleanPath("/a%23b"); !ok || c != "/a#b" {
		t.Errorf("an escaped # is an ordinary byte: %q %v", c, ok)
	}
}
