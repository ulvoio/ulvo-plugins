package pathrule

import "testing"

func TestFold(t *testing.T) {
	for in, want := range map[string]string{
		"":              "",
		"/admin":        "/admin",
		"/ADMIN":        "/admin",
		"/Admin/Users":  "/admin/users",
		"/A-Z_09~.":     "/a-z_09~.",
		"/Ädmin":        "/Ädmin", // A with diaeresis: bytes as they are
		"/ÄDMIN":        "/Ädmin",
		"/admİn":        "/admin", // C4 B0
		"/admın":        "/admin", // C4 B1
		"/ſers":         "/sers",  // C5 BF
		"/Kiosk":        "/kiosk", // E2 84 AA
		"/KIOSK":        "/kiosk",
		"/straße":       "/straße",      // C3 9F is not folded
		"/stra\xdfe":    "/stra\xdfe",   // the byte DF is not folded
		"/\xff\xfeABC":  "/\xff\xfeabc", // not UTF-8: still bytes
		"@[`{":          "@[`{",         // the bytes next to A-Z and a-z
		"/\xc4":         "/\xc4",        // a lead byte alone
		"/\xc4\xb2":     "/\xc4\xb2",    // another letter of the block
		"/\xc5\xbe":     "/\xc5\xbe",
		"/\xe2\x84":     "/\xe2\x84",
		"/\xe2\x84\xab": "/\xe2\x84\xab", // the Angstrom sign stays
		"/%41dmin":      "/%41dmin",      // folding is on the cleaned path, not on escapes
		"/İİK/AZ":       "/iik/az",
	} {
		if got := Fold(in); got != want {
			t.Errorf("Fold(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFoldDoesNotChangeItsArgument(t *testing.T) {
	s := "/ADMIN"
	_ = Fold(s)
	if s != "/ADMIN" {
		t.Fatal("changed")
	}
}
