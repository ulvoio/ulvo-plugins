package pathrule

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

const testKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestAuthIDKnownValue(t *testing.T) {
	// printf 'e-1\0web\0/admin' | shasum -a 256 | cut -c1-16
	if got := AuthID("e-1", "web", "/admin", false); got != "a-ee3ca13a7c4424ff" {
		t.Errorf("got %s", got)
	}
	ids := map[string]bool{}
	for _, c := range []struct {
		env, holder, path string
		exact             bool
	}{
		{"e-1", "web", "/admin", false}, {"e-1", "web", "/admin", true}, {"e-1", "web", "", false},
		{"e-1", "api", "/admin", false}, {"e-2", "web", "/admin", false},
		{"e-1", "we", "b\x00/admin", false}, // the NUL keeps the parts apart
	} {
		id := AuthID(c.env, c.holder, c.path, c.exact)
		if !idOf("a-", id) || ids[id] {
			t.Errorf("%+v: id %s is malformed or not unique", c, id)
		}
		ids[id] = true
	}
}

func TestAuthHashKnownValue(t *testing.T) {
	key, _ := hex.DecodeString(testKeyHex)
	// printf 'alice:test-password-0001' | openssl dgst -sha256 -mac HMAC -macopt hexkey:...
	want := "80706d248b5912cba061de8f12afcc16ef7c073a844eb5a68ddb254fbbfeb284"
	if got := AuthHash(key, "alice", []byte("test-password-0001")); got != want {
		t.Errorf("got %s", got)
	}
	if AuthHash(key, "alice", []byte("test-password-0002")) == want || AuthHash(key, "bob", []byte("test-password-0001")) == want {
		t.Error("a different user or password gave the same hash")
	}
	// The user and the password are separated: ("ab", "c:d") and ("ab:c", "d") differ only by the colon's place.
	if AuthHash(key, "ab", []byte("c:d")) != AuthHash(key, "ab:c", []byte("d")) {
		t.Log("(the join user:password is the contract; a user name has no colon)")
	}
}

func TestBasicCredentials(t *testing.T) {
	pw := "test-password-0001"
	good := b64("alice:" + pw)
	for _, c := range []struct {
		name, header, user, pass string
		kind                     CredKind
	}{
		{"ok", "Basic " + good, "alice", pw, CredOK},
		{"lower scheme", "basic " + good, "alice", pw, CredOK},
		{"upper scheme", "BASIC " + good, "alice", pw, CredOK},
		{"mixed scheme", "bAsIc " + good, "alice", pw, CredOK},
		{"tab and blanks", "Basic \t " + good + " \t", "alice", pw, CredOK},
		{"leading blank", " Basic " + good, "alice", pw, CredOK},
		{"colon in password", "Basic " + b64("alice:a:b"), "alice", "a:b", CredOK},
		{"empty password", "Basic " + b64("alice:"), "alice", "", CredOK},
		{"user 32", "Basic " + b64(strings.Repeat("u", 32)+":x"), strings.Repeat("u", 32), "x", CredOK},
		{"user pattern", "Basic " + b64("a.b_C-9:x"), "a.b_C-9", "x", CredOK},
		{"512 decoded", "Basic " + b64("alice:"+strings.Repeat("p", 506)), "alice", strings.Repeat("p", 506), CredOK},
		{"513 decoded", "Basic " + b64("alice:"+strings.Repeat("p", 507)), "", "", CredBad},
		{"600 decoded", "Basic " + b64("alice:"+strings.Repeat("p", 594)), "", "", CredBad},
		{"no colon", "Basic " + b64("alice"), "", "", CredBad},
		{"empty user", "Basic " + b64(":x"), "", "", CredBad},
		{"user with blank", "Basic " + b64("al ice:x"), "", "", CredBad},
		{"user 33", "Basic " + b64(strings.Repeat("u", 33)+":x"), "", "", CredBad},
		{"user not ascii", "Basic " + b64("alé:x"), "", "", CredBad},
		{"bad alphabet", "Basic !!!!", "", "", CredBad},
		{"url alphabet", "Basic " + base64.URLEncoding.EncodeToString([]byte("alice:\xfb\xff\xfe-x")), "", "", CredBad},
		{"not multiple of four", "Basic YWxpY2U6dGVzdA=", "", "", CredBad},
		{"no padding", "Basic YWxpY2U6dGVzdA", "", "", CredBad},
		{"padding inside", "Basic YWxpY2U6dGV=dA==", "", "", CredBad},
		{"padding too long", "Basic YWxpY2U6dGVzdA======", "", "", CredBad},
		{"blank inside", "Basic YWxp Y2U6dGVzdA==", "", "", CredBad},
		{"trailing word", "Basic " + good + " x", "", "", CredBad},
		{"scheme alone", "Basic", "", "", CredBad},
		{"scheme and blank", "Basic ", "", "", CredBad},
		{"no blank", "Basic" + good, "", "", CredNone},
		{"token over 684", "Basic " + strings.Repeat("QUFB", 172), "", "", CredBad},
		{"empty", "", "", "", CredNone},
		{"bearer", "Bearer abc", "", "", CredNone},
		{"digest", "Digest username=x", "", "", CredNone},
		{"longer scheme", "Basicx " + good, "", "", CredNone},
		{"no scheme", good, "", "", CredNone},
	} {
		user, cred, kind := BasicCredentials(c.header)
		if kind != c.kind || user != c.user || string(cred) != c.pass {
			t.Errorf("%s: got %q %q %v; want %q %q %v", c.name, user, cred, kind, c.user, c.pass, c.kind)
		}
		if kind != CredOK && cred != nil {
			t.Errorf("%s: a header that does not read returned a password", c.name)
		}
	}
	// The border of 684 token bytes: 512 decoded bytes is exactly it.
	if n := len(b64("alice:" + strings.Repeat("p", 506))); n != 684 {
		t.Errorf("512 decoded bytes are %d token bytes, the design says 684", n)
	}
}

func TestIsBasic(t *testing.T) {
	for h, want := range map[string]bool{
		"Basic abc": true, "basic abc": true, "BASIC": true, "Basic": true, "  basic\tabc": true, "Basic\tabc": true,
		"Bearer abc": false, "": false, "Basicx abc": false, "Bas": false, "abc Basic": false, "Digest": false,
	} {
		if IsBasic(h) != want {
			t.Errorf("IsBasic(%q) = %v", h, !want)
		}
	}
}

func testRecord(t *testing.T, users map[string]string) AuthRecord {
	t.Helper()
	key, _ := hex.DecodeString(testKeyHex)
	rec := AuthRecord{ID: AuthID("e-1", "web", "/admin", false), Realm: DefaultRealm, Key: testKeyHex}
	for _, n := range sortedKeys(users) {
		rec.Users = append(rec.Users, AuthUser{Name: n, Hash: AuthHash(key, n, []byte(users[n]))})
	}
	if ps := CheckAuth(rec); len(ps) > 0 {
		t.Fatalf("test record: %v", ps)
	}
	return rec
}

func TestVerifyBasic(t *testing.T) {
	rec := testRecord(t, map[string]string{"alice": "test-password-0001", "bob": "test-password-0002"})
	for _, c := range []struct {
		user, pass string
		want       bool
	}{
		{"alice", "test-password-0001", true},
		{"bob", "test-password-0002", true},
		{"alice", "test-password-0002", false},
		{"alice", "test-password-0001 ", false},
		{"alice", "", false},
		{"carol", "test-password-0001", false},
		{"", "test-password-0001", false},
		{"Alice", "test-password-0001", false},
	} {
		if got := VerifyBasic(rec, c.user, []byte(c.pass)); got != c.want {
			t.Errorf("%s/%s: %v", c.user, c.pass, got)
		}
	}
	empty := rec
	empty.Users = nil
	if VerifyBasic(empty, "alice", []byte("test-password-0001")) {
		t.Error("a record without users let someone in")
	}
	for name, mod := range map[string]func(r *AuthRecord){
		"key short": func(r *AuthRecord) { r.Key = r.Key[:62] },
		"key bad":   func(r *AuthRecord) { r.Key = strings.Repeat("zz", 32) },
		"key empty": func(r *AuthRecord) { r.Key = "" },
		"hash upper": func(r *AuthRecord) {
			r.Users = append([]AuthUser(nil), r.Users...)
			r.Users[0].Hash = strings.ToUpper(r.Users[0].Hash)
		},
		"hash short": func(r *AuthRecord) {
			r.Users = append([]AuthUser(nil), r.Users...)
			r.Users[0].Hash = r.Users[0].Hash[:63]
		},
		"hash empty": func(r *AuthRecord) {
			r.Users = append([]AuthUser(nil), r.Users...)
			r.Users[0].Hash = ""
		},
	} {
		bad := rec
		mod(&bad)
		if VerifyBasic(bad, "alice", []byte("test-password-0001")) {
			t.Errorf("%s: a damaged record let someone in", name)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	for name, tc := range map[string]struct {
		p  []byte
		ok bool
	}{
		"15 bytes":         {[]byte(strings.Repeat("a", 15)), false},
		"16 bytes":         {[]byte(strings.Repeat("a", 16)), true},
		"256 bytes":        {[]byte(strings.Repeat("a", 256)), true},
		"257 bytes":        {[]byte(strings.Repeat("a", 257)), false},
		"8 two-byte runes": {[]byte(strings.Repeat("é", 8)), true}, // 16 bytes, 8 characters
		"7 two-byte runes": {[]byte(strings.Repeat("é", 7)), false},
		"empty":            {nil, false},
		"invalid utf-8":    {append([]byte(strings.Repeat("a", 16)), 0xff), false},
		"tab":              {[]byte("aaaaaaaa\taaaaaaaa"), false},
		"newline":          {[]byte("aaaaaaaa\naaaaaaaa"), false},
		"nul":              {[]byte("aaaaaaaa\x00aaaaaaaa"), false},
		"del":              {[]byte("aaaaaaaa\x7faaaaaaaa"), false},
		"space":            {[]byte("aaaaaaaa aaaaaaaa"), true},
		"0x20 and 0x7e":    {[]byte("aaaaaaaa ~aaaaaaa"), true},
	} {
		err := CheckPassword(tc.p)
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(tc.p) > 0 && strings.Contains(err.Error(), string(tc.p[:1])+string(tc.p[:1])) {
			t.Errorf("%s: the error may hold the password: %v", name, err)
		}
	}
}

func TestPasswordWeak(t *testing.T) {
	for name, tc := range map[string]struct {
		p    string
		weak bool
	}{
		"generated 24":         {"abcdefghijABCDEFGHIJ0123", false},
		"23 bytes":             {"abcdefghijABCDEFGHIJ012", true},
		"24 two classes":       {"abcdefghijklmnopqrstuvwx", true},
		"24 lower and upper":   {"abcdefghijklmABCDEFGHIJK", true},
		"24 lower digit other": {"abcdefghijklmnopqrst-123", false},
		"24 upper digit":       {"ABCDEFGHIJKLMNOPQRST1234", true},
		"non-ascii is other":   {"abcdefghijklm0123456789é", false},
		"long single class":    {strings.Repeat("a", 100), true},
		"16 strong classes":    {"aA1-aA1-aA1-aA1-", true},
	} {
		if got := PasswordWeak([]byte(tc.p)); got != tc.weak {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestSecretRef(t *testing.T) {
	for v, want := range map[string]string{
		"${secret.STAGING_PW}": "STAGING_PW", "${secret.a}": "a", "${secret._x1}": "_x1", "${secret." + strings.Repeat("A", 256) + "}": strings.Repeat("A", 256),
	} {
		if n, ok := SecretRef(v); !ok || n != want {
			t.Errorf("SecretRef(%q) = %q, %v", v, n, ok)
		}
	}
	for _, v := range []string{
		"", "secret.X", "${secret.}", "${secret.X", "secret.X}", "${env.X}", "${secret.X} ", " ${secret.X}", "x${secret.X}", "${secret.X}x",
		"${secret.X}${secret.Y}", "${secret.1X}", "${secret.X-Y}", "${secret.X.Y}", "${secret.X Y}", "${secret.X\n}", "${secret." + strings.Repeat("A", 257) + "}",
		"$${secret.X}", "${SECRET.X}", "${secret.é}", "${secret.X}}", "${secret.X}\n",
	} {
		if n, ok := SecretRef(v); ok {
			t.Errorf("SecretRef(%q) = %q, true", v, n)
		}
	}
}

func TestBasicAuthJSON(t *testing.T) {
	for in, want := range map[string]BasicAuth{
		`false`: {Off: true},
		`{"realm":"R","users":{"alice":"${secret.A}"}}`: {Realm: "R", Users: map[string]string{"alice": "${secret.A}"}},
		`{"users":{"alice":"${secret.A}"}}`:             {Users: map[string]string{"alice": "${secret.A}"}},
		`{}`:                                            {},
	} {
		var b BasicAuth
		if err := json.Unmarshal([]byte(in), &b); err != nil || b.Off != want.Off || b.Realm != want.Realm || len(b.Users) != len(want.Users) {
			t.Errorf("%s: %+v, %v", in, b, err)
		}
	}
	for _, in := range []string{`true`, `"x"`, `1`, `[]`, `{"realm":"R","extra":1}`, `{"off":true}`, `{"users":{"a":1}}`, `{"users":[]}`, `{"realm":1}`} {
		var b BasicAuth
		if err := json.Unmarshal([]byte(in), &b); err == nil {
			t.Errorf("%s: accepted as %+v", in, b)
		}
	}
	// In a rule: false, the object, null (nothing) and an unknown key of the rule.
	var r Rule
	if err := json.Unmarshal([]byte(`{"basic_auth":null}`), &r); err != nil || r.BasicAuth != nil {
		t.Errorf("null: %+v %v", r, err)
	}
	if err := json.Unmarshal([]byte(`{"basic_auth":false}`), &r); err != nil || r.BasicAuth == nil || !r.BasicAuth.Off {
		t.Errorf("false: %+v %v", r, err)
	}
	// Marshal: false and the object; Off with users is an error.
	for _, b := range []BasicAuth{{Off: true}, {Realm: "R", Users: map[string]string{"a": "${secret.A}"}}, {}} {
		out, err := json.Marshal(Rule{BasicAuth: &b})
		if err != nil {
			t.Fatal(err)
		}
		var back Rule
		if err := json.Unmarshal(out, &back); err != nil || back.BasicAuth.Off != b.Off || back.BasicAuth.Realm != b.Realm {
			t.Errorf("round trip of %+v: %s %+v %v", b, out, back, err)
		}
	}
	if out, _ := json.Marshal(Rule{BasicAuth: &BasicAuth{Off: true}}); string(out) != `{"basic_auth":false}` {
		t.Errorf("Off marshals as %s", out)
	}
	if _, err := json.Marshal(BasicAuth{Off: true, Realm: "R"}); err == nil {
		t.Error("Off with a realm marshalled")
	}
	// A stored rule with an unknown key inside basic_auth is refused by the strict decode.
	dec := json.NewDecoder(bytes.NewReader([]byte(`{"basic_auth":{"users":{},"x":1}}`)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&Rule{}); err == nil {
		t.Error("unknown key inside basic_auth accepted")
	}
}

func TestRuleCheckBasicAuth(t *testing.T) {
	ref := "${secret.PW}"
	users := func(n int) map[string]string {
		m := map[string]string{}
		for i := 0; i < n; i++ {
			m["user"+strings.Repeat("x", i%3)+string(rune('a'+i))] = ref
		}
		return m
	}
	for name, tc := range map[string]struct {
		b     BasicAuth
		field string // "" accepted
	}{
		"ok":             {BasicAuth{Users: map[string]string{"alice": ref}}, ""},
		"off":            {BasicAuth{Off: true}, ""},
		"realm":          {BasicAuth{Realm: "My site_1.0-x", Users: users(1)}, ""},
		"16 users":       {BasicAuth{Users: users(16)}, ""},
		"17 users":       {BasicAuth{Users: users(17)}, "basic_auth.users"},
		"no users":       {BasicAuth{Realm: "x"}, "basic_auth.users"},
		"off with users": {BasicAuth{Off: true, Users: users(1)}, "basic_auth"},
		"realm quote":    {BasicAuth{Realm: `a"b`, Users: users(1)}, "basic_auth.realm"},
		"realm 65":       {BasicAuth{Realm: strings.Repeat("r", 65), Users: users(1)}, "basic_auth.realm"},
		"realm 64":       {BasicAuth{Realm: strings.Repeat("r", 64), Users: users(1)}, ""},
		"realm CR":       {BasicAuth{Realm: "a\rb", Users: users(1)}, "basic_auth.realm"},
		"realm LF":       {BasicAuth{Realm: "a\nb", Users: users(1)}, "basic_auth.realm"},
		"realm colon":    {BasicAuth{Realm: "a:b", Users: users(1)}, "basic_auth.realm"},
		"realm utf8":     {BasicAuth{Realm: "café", Users: users(1)}, "basic_auth.realm"},
		"user blank":     {BasicAuth{Users: map[string]string{"al ice": ref}}, "basic_auth.users"},
		"user colon":     {BasicAuth{Users: map[string]string{"al:ice": ref}}, "basic_auth.users"},
		"user 33":        {BasicAuth{Users: map[string]string{strings.Repeat("u", 33): ref}}, "basic_auth.users"},
		"user 32":        {BasicAuth{Users: map[string]string{strings.Repeat("u", 32): ref}}, ""},
		"user empty":     {BasicAuth{Users: map[string]string{"": ref}}, "basic_auth.users"},
		"user CR":        {BasicAuth{Users: map[string]string{"a\r": ref}}, "basic_auth.users"},
		"value literal":  {BasicAuth{Users: map[string]string{"alice": "hunter2hunter2hunter2"}}, "basic_auth.users.alice"},
		"value empty":    {BasicAuth{Users: map[string]string{"alice": ""}}, "basic_auth.users.alice"},
		"value two refs": {BasicAuth{Users: map[string]string{"alice": ref + ref}}, "basic_auth.users.alice"},
		"value env":      {BasicAuth{Users: map[string]string{"alice": "${env.PW}"}}, "basic_auth.users.alice"},
		"value suffix":   {BasicAuth{Users: map[string]string{"alice": ref + "x"}}, "basic_auth.users.alice"},
		"value bad name": {BasicAuth{Users: map[string]string{"alice": "${secret.1PW}"}}, "basic_auth.users.alice"},
	} {
		b := tc.b
		ps := Rule{BasicAuth: &b}.Check()
		if tc.field == "" && len(ps) > 0 {
			t.Errorf("%s: refused: %v", name, ps)
		}
		if tc.field != "" && !has(ps, tc.field) {
			t.Errorf("%s: want a problem on %s, got %v", name, tc.field, ps)
		}
		for _, p := range ps {
			if strings.Contains(p.Text, "hunter2") {
				t.Errorf("%s: a problem text holds the value: %v", name, p)
			}
		}
	}
}

func TestCheckAuthRecord(t *testing.T) {
	good := testRecord(t, map[string]string{"alice": "test-password-0001", "bob": "test-password-0002"})
	if ps := CheckAuth(good); len(ps) > 0 {
		t.Fatal(ps)
	}
	for name, tc := range map[string]struct {
		mod   func(r *AuthRecord)
		field string
	}{
		"id prefix":   {func(r *AuthRecord) { r.ID = "r" + r.ID[1:] }, "auth.id"},
		"id upper":    {func(r *AuthRecord) { r.ID = "a-" + strings.ToUpper(r.ID[2:]) }, "auth.id"},
		"id short":    {func(r *AuthRecord) { r.ID = r.ID[:10] }, "auth.id"},
		"id LF":       {func(r *AuthRecord) { r.ID = r.ID[:17] + "\n" }, "auth.id"},
		"realm":       {func(r *AuthRecord) { r.Realm = "" }, "auth.realm"},
		"realm CR":    {func(r *AuthRecord) { r.Realm = "a\rb" }, "auth.realm"},
		"key short":   {func(r *AuthRecord) { r.Key = r.Key[:60] }, "auth.key"},
		"key upper":   {func(r *AuthRecord) { r.Key = strings.ToUpper(r.Key) }, "auth.key"},
		"key not hex": {func(r *AuthRecord) { r.Key = strings.Repeat("g", 64) }, "auth.key"},
		"unsorted":    {func(r *AuthRecord) { r.Users = []AuthUser{r.Users[1], r.Users[0]} }, "auth.users"},
		"twice":       {func(r *AuthRecord) { r.Users = []AuthUser{r.Users[0], r.Users[0]} }, "auth.users"},
		"user name":   {func(r *AuthRecord) { r.Users = []AuthUser{{Name: "a b", Hash: r.Users[0].Hash}} }, "auth.users"},
		"hash":        {func(r *AuthRecord) { r.Users = []AuthUser{{Name: "a", Hash: "abc"}} }, "auth.users"},
		"17 users": {func(r *AuthRecord) {
			r.Users = nil
			for i := 0; i < 17; i++ {
				r.Users = append(r.Users, AuthUser{Name: "u" + string(rune('a'+i)), Hash: strings.Repeat("a", 64)})
			}
		}, "auth.users"},
	} {
		r := good
		tc.mod(&r)
		ps := CheckAuth(r)
		if !has(ps, tc.field) {
			t.Errorf("%s: want a problem on %s, got %v", name, tc.field, ps)
		}
		for _, p := range ps {
			if strings.Contains(p.Text, good.Key) || strings.Contains(p.Text, good.Users[0].Hash) {
				t.Errorf("%s: a problem text holds the key or a hash", name)
			}
		}
	}
	none := good
	none.Users = nil
	if ps := CheckAuth(none); len(ps) > 0 {
		t.Errorf("no users is a valid record (nobody gets in): %v", ps)
	}
	full := testRecord(t, map[string]string{})
	full.Realm = strings.Repeat("R", 64)
	for i := 0; i < MaxUsers; i++ {
		full.Users = append(full.Users, AuthUser{Name: strings.Repeat(string(rune('a'+i)), 32), Hash: strings.Repeat("a", 64)})
	}
	if b, _ := json.Marshal(full); len(b) > MaxAuthRecordBytes || CheckAuth(full) != nil {
		t.Errorf("the largest valid record is %d bytes (cap %d): %v", len(b), MaxAuthRecordBytes, CheckAuth(full))
	}
}
