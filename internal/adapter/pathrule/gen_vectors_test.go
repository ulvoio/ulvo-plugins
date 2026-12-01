package pathrule

// The generator of the vectors added in round 15f-2 (version 2 of
// testdata/rules15f.json). Run it with
//
//	go test ./internal/pathrule -run TestGenerateVectors -update
//
// It keeps every group of round 15f-1 as it is in the file, replaces the
// groups and entries of round 15f-2 (the accept and refuse names that start
// with "p15f2_", the tables and requests it names, the new top-level groups)
// and writes the file back, one entry to a line. The expected values are
// written out here, not computed with the functions under test, except
// hashes, which are computed with the standard library directly. The hash
// to put into VectorsSHA256 is printed.
//
// This file is part of the byte-identical copy of the package (the
// plugins repository holds it too); it does nothing without -update.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "regenerate testdata/rules15f.json")

const (
	genKeyHex   = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	genRealm    = "Private"
	genPassword = "test-password-0001"
)

type docEntry struct {
	key string
	val json.RawMessage
}

func marshalNoEscape(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	return bytes.TrimRight(b.Bytes(), "\n")
}

func readDoc(t *testing.T, data []byte) []docEntry {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("not an object: %v", err)
	}
	var out []docEntry
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			t.Fatal(err)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, docEntry{k.(string), raw})
	}
	return out
}

func setDoc(doc []docEntry, key string, val any) []docEntry {
	raw := json.RawMessage(marshalNoEscape(val))
	for i := range doc {
		if doc[i].key == key {
			doc[i].val = raw
			return doc
		}
	}
	return append(doc, docEntry{key, raw})
}

func getDoc(doc []docEntry, key string) json.RawMessage {
	for _, e := range doc {
		if e.key == key {
			return e.val
		}
	}
	return nil
}

// keepElems returns the elements of array raw for which drop is false, each
// in compact form.
func keepElems(t *testing.T, raw json.RawMessage, drop func(m map[string]json.RawMessage) bool) []json.RawMessage {
	t.Helper()
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil {
		t.Fatal(err)
	}
	var out []json.RawMessage
	for _, e := range elems {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(e, &m); err != nil {
			t.Fatal(err)
		}
		if drop(m) {
			continue
		}
		var c bytes.Buffer
		if err := json.Compact(&c, e); err != nil {
			t.Fatal(err)
		}
		out = append(out, c.Bytes())
	}
	return out
}

func rawString(r json.RawMessage) string {
	var s string
	_ = json.Unmarshal(r, &s)
	return s
}

func writeDoc(doc []docEntry) []byte {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, e := range doc {
		fmt.Fprintf(&b, "  %q: ", e.key)
		var any1 any
		_ = json.Unmarshal(e.val, &any1)
		switch v := any1.(type) {
		case []any:
			if e.key == "closed_response_headers" || len(v) == 0 {
				b.Write(compactRaw(e.val))
				break
			}
			var elems []json.RawMessage
			_ = json.Unmarshal(e.val, &elems)
			b.WriteString("[\n")
			for j, el := range elems {
				b.WriteString("    ")
				b.Write(compactRaw(el))
				if j < len(elems)-1 {
					b.WriteByte(',')
				}
				b.WriteByte('\n')
			}
			b.WriteString("  ]")
		case map[string]any:
			var m map[string]json.RawMessage
			_ = json.Unmarshal(e.val, &m)
			keys := orderedKeys(e.val)
			b.WriteString("{\n")
			for j, k := range keys {
				fmt.Fprintf(&b, "    %q: ", k)
				b.Write(compactRaw(m[k]))
				if j < len(keys)-1 {
					b.WriteByte(',')
				}
				b.WriteByte('\n')
			}
			b.WriteString("  }")
		default:
			b.Write(compactRaw(e.val))
		}
		if i < len(doc)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("}\n")
	return b.Bytes()
}

func compactRaw(r json.RawMessage) []byte {
	var c bytes.Buffer
	if err := json.Compact(&c, r); err != nil {
		panic(err)
	}
	return c.Bytes()
}

// orderedKeys lists the keys of a JSON object in file order.
func orderedKeys(raw json.RawMessage) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	_, _ = dec.Token()
	var keys []string
	for dec.More() {
		k, _ := dec.Token()
		keys = append(keys, k.(string))
		var skip json.RawMessage
		_ = dec.Decode(&skip)
	}
	return keys
}

func genHMAC(keyHex, user, password string) string {
	key, _ := hex.DecodeString(keyHex)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(user + ":" + password))
	return hex.EncodeToString(m.Sum(nil))
}

func genAuthID(env, holder, path string, exact bool) string {
	in := env + "\x00" + holder + "\x00" + path
	if exact {
		in += "\x00="
	}
	s := sha256.Sum256([]byte(in))
	return "a-" + hex.EncodeToString(s[:8])
}

func basicHeader(userpass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(userpass))
}

func genBasic() []BasicVector {
	pw := genPassword
	v := []BasicVector{
		{Header: basicHeader("alice:" + pw), User: "alice", Password: pw, Kind: "ok"},
		{Header: "basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw)), User: "alice", Password: pw, Kind: "ok"},
		{Header: "BASIC " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw)), User: "alice", Password: pw, Kind: "ok"},
		{Header: "Basic \t " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw)) + " \t", User: "alice", Password: pw, Kind: "ok"},
		{Header: basicHeader("alice:pass:with:colons-0001"), User: "alice", Password: "pass:with:colons-0001", Kind: "ok"},
		{Header: basicHeader("a.b_c-D9:" + pw), User: "a.b_c-D9", Password: pw, Kind: "ok"},
		{Header: basicHeader(strings.Repeat("u", 32) + ":" + pw), User: strings.Repeat("u", 32), Password: pw, Kind: "ok"},
		{Header: basicHeader("alice:" + strings.Repeat("p", 506)), User: "alice", Password: strings.Repeat("p", 506), Kind: "ok"}, // 512 decoded
		{Header: basicHeader("alice:" + strings.Repeat("p", 507)), Kind: "bad"},                                                   // 513 decoded
		{Header: basicHeader("alice:" + strings.Repeat("p", 594)), Kind: "bad"},                                                   // 600 decoded
		{Header: basicHeader("alice"), Kind: "bad"},                                                                               // no colon
		{Header: basicHeader(":" + pw), Kind: "bad"},                                                                              // empty user
		{Header: basicHeader("al ice:" + pw), Kind: "bad"},
		{Header: basicHeader(strings.Repeat("u", 33) + ":" + pw), Kind: "bad"},
		{Header: basicHeader("alé:" + pw), Kind: "bad"},
		{Header: "Basic !!!!", Kind: "bad"},
		{Header: "Basic YWxpY2U6dGVzdA=", Kind: "bad"},      // not a multiple of four
		{Header: "Basic YWxpY2U6dGVzdA", Kind: "bad"},       // no padding
		{Header: "Basic YWxpY2U6dGV=dA==", Kind: "bad"},     // padding in the middle
		{Header: "Basic YWxpY2U6dGVzdA======", Kind: "bad"}, // too much padding
		{Header: "Basic YWxp Y2U6dGVzdA==", Kind: "bad"},    // a blank inside
		{Header: "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw)) + " x", Kind: "bad"},
		{Header: "Basic " + base64.RawURLEncoding.EncodeToString([]byte("alice:"+pw+"???")), Kind: "bad"}, // URL alphabet, no padding
		{Header: "Basic", Kind: "bad"},
		{Header: "Basic ", Kind: "bad"},
		{Header: "Basic\t", Kind: "bad"},
		{Header: "", Kind: "none"},
		{Header: "Bearer abc.def", Kind: "none"},
		{Header: "Digest username=\"alice\"", Kind: "none"},
		{Header: "Basicx " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw)), Kind: "none"},
		{Header: base64.StdEncoding.EncodeToString([]byte("alice:" + pw)), Kind: "none"},
	}
	return v
}

func genAuthIDs() []AuthIDVector {
	var out []AuthIDVector
	for _, c := range []struct {
		env, holder, path string
		exact             bool
	}{
		{"e-1", "web", "/admin", false},
		{"e-1", "web", "/admin", true},
		{"e-1", "web", "", false},
		{"e-1", "web", "/", false},
		{"e-1", "api", "/admin", false},
		{"e-2", "web", "/admin", false},
		{"e-1", "we", "b\x00/admin", false}, // the NUL separates: no two inputs run together
		{"e-1", "web", "/admin/x", false},
	} {
		out = append(out, AuthIDVector{Env: c.env, Holder: c.holder, Path: c.path, Exact: c.exact, ID: genAuthID(c.env, c.holder, c.path, c.exact)})
	}
	return out
}

func genAuthHashes() []AuthHashVector {
	var out []AuthHashVector
	for _, c := range []struct{ key, user, pw string }{
		{genKeyHex, "alice", "test-password-0001"},
		{genKeyHex, "bob", "test-password-0002"},
		{genKeyHex, "alice", "test-password-0002"},
		{genKeyHex, "alice", "pass:with:colons-0001"},
		{strings.Repeat("00", 32), "alice", "test-password-0001"},
		{strings.Repeat("ff", 32), "alice", "test-password-0001"},
		{genKeyHex, "a.b_c-D9", "pässwörd-test-0001"},
		{genKeyHex, "alice", strings.Repeat("p", 256)},
	} {
		out = append(out, AuthHashVector{Key: c.key, User: c.user, Password: c.pw, Hash: genHMAC(c.key, c.user, c.pw)})
	}
	return out
}

func genClientKeys() []ClientKeyVector {
	return []ClientKeyVector{
		{"192.0.2.7", "c0000207", ""},
		{"::ffff:192.0.2.7", "c0000207", ""},
		{"203.0.113.255", "cb0071ff", ""},
		{"0.0.0.0", "00000000", ""},
		{"2001:db8:1:2:3::9", "20010db800010002", "20010db80001"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "20010db800010002", "20010db80001"},
		{"2001:db8:1:3::1", "20010db800010003", "20010db80001"},
		{"2001:db8:2:2::1", "20010db800020002", "20010db80002"},
		{"2001:db8::1", "20010db800000000", "20010db80000"},
		{"::1", "0000000000000000", "000000000000"},
		{"64:ff9b::192.0.2.7", "0064ff9b00000000", "0064ff9b0000"}, // NAT64, not v4-mapped
		{"2001:db8:1:2::9%eth0", "20010db800010002", "20010db80001"},
	}
}

func genWindows() []WindowVector {
	return []WindowVector{
		{1764547259, 60, 29409120, 1},
		{1764547260, 60, 29409121, 60},
		{1764547261, 60, 29409121, 59},
		{1764547200, 60, 29409120, 60},
		{1764547259, 1, 1764547259, 1},
		{0, 60, 0, 60},
		{59, 60, 0, 1},
		{60, 60, 1, 60},
		{1, 1, 1, 1},
	}
}

func genCookies() []CookieVector {
	secure := Cookies{Secure: true}
	httpOnly := Cookies{HTTPOnly: true}
	all := Cookies{Secure: true, HTTPOnly: true, SameSite: "lax"}
	long := "big=" + strings.Repeat("x", 5*1024) + "; Path=/"
	return []CookieVector{
		{"id=secure; Path=/", secure, "id=secure; Path=/; Secure", true},
		{"id=1;\tPath=/", httpOnly, "id=1;\tPath=/; HttpOnly", true},
		{"id=1; Path=/", all, "id=1; Path=/; Secure; HttpOnly; SameSite=Lax", true},
		{"id=1", all, "id=1; Secure; HttpOnly; SameSite=Lax", true},
		{"id=1; Path=/", Cookies{SameSite: "strict"}, "id=1; Path=/; SameSite=Strict", true},
		{"id=1; Path=/", Cookies{Secure: true, SameSite: "none"}, "id=1; Path=/; Secure; SameSite=None", true},
		{"id=1; Secure", secure, "id=1; Secure", true},
		{"id=1; SECURE", secure, "id=1; SECURE", true},
		{"id=1; secure=x", secure, "id=1; secure=x", true},
		{"id=1; \tsecure \t; Path=/", secure, "id=1; \tsecure \t; Path=/", true},
		{"id=1; httponly", httpOnly, "id=1; httponly", true},
		{"id=1; HttpOnly; Secure; SameSite=None", all, "id=1; HttpOnly; Secure; SameSite=None", true},
		{"id=1; samesite=Strict", all, "id=1; samesite=Strict; Secure; HttpOnly", true},
		{"id=1; SameSite=Lax; SameSite=None", Cookies{SameSite: "strict"}, "id=1; SameSite=Lax; SameSite=None", true},
		{"id=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/", secure, "id=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Path=/; Secure", true},
		{"id=1; Path=/", Cookies{}, "id=1; Path=/", true},
		{"id=a=b=c; Path=/", secure, "id=a=b=c; Path=/; Secure", true},
		{"id=; Path=/", secure, "id=; Path=/; Secure", true},
		{"=v; Path=/", secure, "=v; Path=/; Secure", true},
		{"id=1; Path=/;", secure, "id=1; Path=/;; Secure", true},
		{"id=1; Max-Age=0; Domain=example.test", httpOnly, "id=1; Max-Age=0; Domain=example.test; HttpOnly", true},
		{"id=1; Path=/; Secure-Not=1", secure, "id=1; Path=/; Secure-Not=1; Secure", true}, // an attribute that only starts like one
		{"id=é; Path=/", secure, "id=é; Path=/; Secure", true},
		{long, all, long + "; Secure; HttpOnly; SameSite=Lax", true},
		{"garbage", secure, "", false},
		{"", secure, "", false},
		{"; Path=/", secure, "", false},
		{"id=1; Path=/\r", secure, "", false},
		{"id=1\nX: y", secure, "", false},
		{"id=1; Path=/\x00", secure, "", false},
		{"id=1; Path=/\x7f", secure, "", false},
		{"id=1;\x01Path=/", secure, "", false},
		{"garbage; Secure", secure, "", false},
	}
}

func genCaches() []CacheVector {
	return []CacheVector{
		{"public, max-age=600", true, "max-age=600, private"},
		{"", false, "private"},
		{"", true, "private"},
		{"private", true, "private"},
		{"PRIVATE", true, "PRIVATE"},
		{"no-store", true, "no-store"},
		{"No-Store, public", true, "No-Store"},
		{"public, s-maxage=60, max-age=10", true, "max-age=10, private"},
		{"S-MaxAge=60", true, "private"},
		{"public", true, "private"},
		{"PUBLIC, max-age=5", true, "max-age=5, private"},
		{"max-age=0, must-revalidate", true, "max-age=0, must-revalidate, private"},
		{"no-cache", true, "no-cache, private"},
		{"private, max-age=60", true, "private, max-age=60"},
		{"max-age=60,private", true, "max-age=60, private"},
		{" public ,  max-age=60 ", true, "max-age=60, private"},
		{`private="Set-Cookie"`, true, `private="Set-Cookie", private`},
		{`no-cache="a, b", public`, true, `no-cache="a, b", private`},
		{"public,,max-age=1", true, "max-age=1, private"},
		{"immutable, max-age=31536000, public", true, "immutable, max-age=31536000, private"},
	}
}

func genAuthRecord(env, holder, path string, exact bool, users map[string]string) AuthRecord {
	rec := AuthRecord{ID: genAuthID(env, holder, path, exact), Realm: genRealm, Key: genKeyHex}
	for _, n := range sortedKeys(users) {
		rec.Users = append(rec.Users, AuthUser{Name: n, Hash: genHMAC(genKeyHex, n, users[n])})
	}
	return rec
}

func rid(s string) string { // a route id of the vectors' own, "r-" and 16 hex
	sum := sha256.Sum256([]byte(s))
	return "r-" + hex.EncodeToString(sum[:8])
}

func genRefuseAccept() (accept []FieldsVector, refuse []RefuseVector) {
	okRec := genAuthRecord("e-1", "web", "/admin", false, map[string]string{"alice": "test-password-0001"})
	okID, okRate := okRec.ID, rid("rate")
	acc := func(name string, f Fields) { accept = append(accept, FieldsVector{Name: "p15f2_" + name, Fields: f}) }
	ref := func(name, field string, f Fields) {
		refuse = append(refuse, RefuseVector{Name: "p15f2_" + name, Fields: f, Field: field})
	}
	accAuth := func(name string, a AuthRecord) {
		accept = append(accept, FieldsVector{Name: "p15f2_" + name, Auth: &a})
	}
	refAuth := func(name, field string, a AuthRecord) {
		refuse = append(refuse, RefuseVector{Name: "p15f2_" + name, Auth: &a, Field: field})
	}
	acc("auth", Fields{Auth: okID})
	acc("rate_1_s", Fields{Rate: &RateLimit{ID: okRate, Requests: 1, PerSeconds: 1}})
	acc("rate_max_m", Fields{Rate: &RateLimit{ID: okRate, Requests: MaxRateRequests, PerSeconds: 60}})
	acc("max_requests_1", Fields{MaxRequests: &InFlight{ID: okRate, Requests: 1}})
	acc("max_requests_max", Fields{MaxRequests: &InFlight{ID: okRate, Requests: MaxInFlight}})
	acc("cookies_all", Fields{Cookies: &Cookies{Secure: true, HTTPOnly: true, SameSite: "lax"}})
	acc("cookies_none_secure", Fields{Cookies: &Cookies{Secure: true, SameSite: "none"}})
	acc("cookies_strict", Fields{Cookies: &Cookies{SameSite: "strict"}})
	acc("cookies_empty", Fields{Cookies: &Cookies{}})
	for _, n := range RequestHeaderNames {
		if n.Mode == SetOrRemove {
			acc("rq_set_"+strings.ToLower(n.Name), Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{n.Name, "x"}}}})
		}
		acc("rq_remove_"+strings.ToLower(n.Name), Fields{RequestHeaders: &WireReqHeaders{Remove: []string{n.Name}}})
	}
	acc("rq_value_1024", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", strings.Repeat("v", MaxReqHeaderValue)}}}})
	acc("rq_value_data", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"X-Forwarded-Prefix", `a; b # c " ' \ %[src] $host ${x}`}}}})
	acc("rq_both", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"Accept-Language", "de"}, {"User-Agent", "u"}}, Remove: []string{"Cookie", "Referer"}}})
	accAuth("auth_record_no_users", AuthRecord{ID: okID, Realm: genRealm, Key: genKeyHex, Users: []AuthUser{}})
	accAuth("auth_record_one_user", okRec)
	{
		users := map[string]string{}
		for i := 0; i < MaxUsers; i++ {
			users[fmt.Sprintf("user%02d", i)] = fmt.Sprintf("test-password-%04d", i)
		}
		rec := genAuthRecord("e-1", "web", "/admin", false, users)
		rec.Realm = strings.Repeat("R", 64)
		accAuth("auth_record_16_users", rec)
	}
	accAuth("auth_record_user_32", func() AuthRecord {
		r := okRec
		r.Users = []AuthUser{{Name: strings.Repeat("u", 32), Hash: okRec.Users[0].Hash}}
		return r
	}())
	accept = append(accept,
		FieldsVector{Name: "p15f2_timeout_3600_with_max_requests", Fields: Fields{MaxRequests: &InFlight{ID: okRate, Requests: 1}}, Timeout: 3600},
		FieldsVector{Name: "p15f2_timeout_3600_with_100", Fields: Fields{MaxRequests: &InFlight{ID: okRate, Requests: MaxLongInFlight}}, Timeout: 3600},
		FieldsVector{Name: "p15f2_timeout_300_alone", Timeout: 300},
	)

	ref("auth_short", "auth", Fields{Auth: "a-0123"})
	ref("auth_prefix", "auth", Fields{Auth: "b-0123456789abcdef"})
	ref("auth_upper_hex", "auth", Fields{Auth: "a-0123456789ABCDEF"})
	ref("auth_17_hex", "auth", Fields{Auth: "a-0123456789abcdef0"})
	ref("auth_not_hex", "auth", Fields{Auth: "a-0123456789abcdeg"})
	ref("auth_cr", "auth", Fields{Auth: "a-0123456789abcde\r"})
	ref("auth_lf", "auth", Fields{Auth: "a-0123456789abcde\n"})
	ref("rate_zero", "rate", Fields{Rate: &RateLimit{ID: okRate, Requests: 0, PerSeconds: 1}})
	ref("rate_over", "rate", Fields{Rate: &RateLimit{ID: okRate, Requests: MaxRateRequests + 1, PerSeconds: 60}})
	ref("rate_per_0", "rate", Fields{Rate: &RateLimit{ID: okRate, Requests: 1, PerSeconds: 0}})
	ref("rate_per_2", "rate", Fields{Rate: &RateLimit{ID: okRate, Requests: 1, PerSeconds: 2}})
	ref("rate_per_61", "rate", Fields{Rate: &RateLimit{ID: okRate, Requests: 1, PerSeconds: 61}})
	ref("rate_id_empty", "rate", Fields{Rate: &RateLimit{Requests: 1, PerSeconds: 1}})
	ref("rate_id_bad", "rate", Fields{Rate: &RateLimit{ID: "x", Requests: 1, PerSeconds: 1}})
	ref("rate_id_cr", "rate", Fields{Rate: &RateLimit{ID: "r-0123456789abcde\r", Requests: 1, PerSeconds: 1}})
	ref("rate_id_lf", "rate", Fields{Rate: &RateLimit{ID: "r-0123456789abcde\n", Requests: 1, PerSeconds: 1}})
	ref("max_requests_zero", "max_requests", Fields{MaxRequests: &InFlight{ID: okRate, Requests: 0}})
	ref("max_requests_over", "max_requests", Fields{MaxRequests: &InFlight{ID: okRate, Requests: MaxInFlight + 1}})
	ref("max_requests_id_bad", "max_requests", Fields{MaxRequests: &InFlight{ID: "r-1", Requests: 1}})
	ref("max_requests_id_lf", "max_requests", Fields{MaxRequests: &InFlight{ID: "r-0123456789abcde\n", Requests: 1}})
	ref("cookies_none_without_secure", "cookies.same_site", Fields{Cookies: &Cookies{SameSite: "none"}})
	ref("cookies_none_http_only", "cookies.same_site", Fields{Cookies: &Cookies{HTTPOnly: true, SameSite: "none"}})
	ref("cookies_upper_lax", "cookies.same_site", Fields{Cookies: &Cookies{SameSite: "Lax"}})
	ref("cookies_unknown", "cookies.same_site", Fields{Cookies: &Cookies{SameSite: "weird"}})
	ref("cookies_cr", "cookies.same_site", Fields{Cookies: &Cookies{SameSite: "lax\r"}})
	ref("cookies_lf", "cookies.same_site", Fields{Cookies: &Cookies{SameSite: "lax\n"}})
	closed := append([]string{}, ClosedRequestHeaders...)
	closed = append(closed, "Podos-Route", "Podos-Client", "Sec-WebSocket-Key", "Sec-WebSocket-Protocol") // origin is in the list already
	for _, n := range closed {
		ref("rq_closed_set_"+strings.ToLower(n), "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{n, "x"}}}})
		ref("rq_closed_remove_"+strings.ToLower(n), "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{n}}})
	}
	for _, n := range []string{"Origin", "ORIGIN", "origin", "oRiGiN", "HOST", "PODOS-ROUTE", "SEC-WEBSOCKET-KEY"} {
		ref("rq_closed_case_"+n, "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{n}}})
	}
	for _, n := range []string{"Authorization", "Cookie", "Referer", "If-None-Match", "If-Modified-Since"} {
		ref("rq_remove_only_"+strings.ToLower(n), "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{n, "x"}}}})
	}
	ref("rq_not_listed", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"X-Custom", "x"}}}})
	ref("rq_not_listed_remove", "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"X-Custom"}}})
	ref("rq_lower_case_name", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"user-agent", "x"}}}})
	ref("rq_twice_set", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", "a"}, {"User-Agent", "b"}}}})
	ref("rq_set_and_remove", "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"X-Script-Name", "a"}}, Remove: []string{"X-Script-Name"}}})
	ref("rq_remove_twice", "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"Cookie", "Cookie"}}})
	ref("rq_value_empty", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", ""}}}})
	ref("rq_value_1025", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", strings.Repeat("v", MaxReqHeaderValue+1)}}}})
	for _, c := range [][2]string{{"cr", "a\rb"}, {"lf", "a\nb"}, {"tab", "a\tb"}, {"nul", "a\x00b"}, {"del", "a\x7fb"}, {"high", "aéb"}} {
		ref("rq_value_"+c[0], "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", c[1]}}}})
	}
	ref("rq_name_cr", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent\r", "x"}}}})
	ref("rq_name_lf", "request_headers.remove", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"Cookie\n"}}})
	ref("rq_name_colon", "request_headers.set", Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent:", "x"}}}})

	with := func(f func(r *AuthRecord)) AuthRecord {
		r := genAuthRecord("e-1", "web", "/admin", false, map[string]string{"alice": "test-password-0001", "bob": "test-password-0002"})
		f(&r)
		return r
	}
	var seventeen []AuthUser
	for i := 0; i <= MaxUsers; i++ {
		seventeen = append(seventeen, AuthUser{Name: fmt.Sprintf("user%02d", i), Hash: okRec.Users[0].Hash})
	}
	refAuth("auth_17_users", "auth.users", with(func(r *AuthRecord) { r.Users = seventeen }))
	refAuth("auth_key_short", "auth.key", with(func(r *AuthRecord) { r.Key = genKeyHex[:62] }))
	refAuth("auth_key_long", "auth.key", with(func(r *AuthRecord) { r.Key = genKeyHex + "00" }))
	refAuth("auth_key_upper", "auth.key", with(func(r *AuthRecord) { r.Key = strings.ToUpper(genKeyHex) }))
	refAuth("auth_key_not_hex", "auth.key", with(func(r *AuthRecord) { r.Key = "g" + genKeyHex[1:] }))
	refAuth("auth_key_empty", "auth.key", with(func(r *AuthRecord) { r.Key = "" }))
	refAuth("auth_id_prefix", "auth.id", with(func(r *AuthRecord) { r.ID = "r" + r.ID[1:] }))
	refAuth("auth_id_short", "auth.id", with(func(r *AuthRecord) { r.ID = r.ID[:17] }))
	refAuth("auth_id_upper", "auth.id", with(func(r *AuthRecord) { r.ID = strings.ToUpper(r.ID[:2]) + strings.ToUpper(r.ID[2:]) }))
	refAuth("auth_id_empty", "auth.id", with(func(r *AuthRecord) { r.ID = "" }))
	refAuth("auth_id_lf", "auth.id", with(func(r *AuthRecord) { r.ID = r.ID[:17] + "\n" }))
	refAuth("auth_realm_empty", "auth.realm", with(func(r *AuthRecord) { r.Realm = "" }))
	refAuth("auth_realm_65", "auth.realm", with(func(r *AuthRecord) { r.Realm = strings.Repeat("R", 65) }))
	refAuth("auth_realm_quote", "auth.realm", with(func(r *AuthRecord) { r.Realm = `Pri"vate` }))
	refAuth("auth_realm_cr", "auth.realm", with(func(r *AuthRecord) { r.Realm = "Pri\rvate" }))
	refAuth("auth_realm_lf", "auth.realm", with(func(r *AuthRecord) { r.Realm = "Pri\nvate" }))
	refAuth("auth_realm_backslash", "auth.realm", with(func(r *AuthRecord) { r.Realm = `Pri\vate` }))
	refAuth("auth_realm_colon", "auth.realm", with(func(r *AuthRecord) { r.Realm = "Pri:vate" }))
	refAuth("auth_user_space", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = "al ice" }))
	refAuth("auth_user_cr", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = "alice\r" }))
	refAuth("auth_user_lf", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = "alice\n" }))
	refAuth("auth_user_33", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = strings.Repeat("u", 33) }))
	refAuth("auth_user_empty", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = "" }))
	refAuth("auth_user_colon", "auth.users", with(func(r *AuthRecord) { r.Users[0].Name = "al:ice" }))
	refAuth("auth_hash_short", "auth.users", with(func(r *AuthRecord) { r.Users[0].Hash = r.Users[0].Hash[:63] }))
	refAuth("auth_hash_upper", "auth.users", with(func(r *AuthRecord) { r.Users[0].Hash = strings.ToUpper(r.Users[0].Hash) }))
	refAuth("auth_hash_empty", "auth.users", with(func(r *AuthRecord) { r.Users[0].Hash = "" }))
	refAuth("auth_users_unsorted", "auth.users", with(func(r *AuthRecord) { r.Users[0], r.Users[1] = r.Users[1], r.Users[0] }))
	refAuth("auth_users_twice", "auth.users", with(func(r *AuthRecord) { r.Users[1].Name = r.Users[0].Name }))
	refuse = append(refuse,
		RefuseVector{Name: "p15f2_timeout_3600_alone", Timeout: 3600, Field: "timeout"},
		RefuseVector{Name: "p15f2_timeout_3600_101", Fields: Fields{MaxRequests: &InFlight{ID: okRate, Requests: MaxLongInFlight + 1}}, Timeout: 3600, Field: "timeout"},
		RefuseVector{Name: "p15f2_timeout_3600_rate_only", Fields: Fields{Rate: &RateLimit{ID: okRate, Requests: 1, PerSeconds: 1}}, Timeout: 3600, Field: "timeout"},
	)
	return accept, refuse
}

func passwordTables() map[string]VectorTable {
	adminRec := genAuthRecord("e-1", "web", "/admin", false, map[string]string{"alice": "test-password-0001", "bob": "test-password-0002"})
	return map[string]VectorTable{
		"password_root": {
			Auth:  []AuthRecord{adminRec},
			Hosts: []VectorHost{{Host: "a.example.test", TLS: "self-signed", Guarded: true, StripBasic: true}},
			Routes: []VectorRoute{
				{ID: "r-root", Host: "a.example.test", Path: "", Backend: "b"},
				{ID: "r-admin", Host: "a.example.test", Path: "/admin", Backend: "a", Fields: Fields{Auth: adminRec.ID}},
			},
		},
		"request_headers": {
			Hosts: []VectorHost{{Host: "a.example.test", TLS: "self-signed"}},
			Routes: []VectorRoute{
				{ID: "r-plain", Host: "a.example.test", Path: "", Backend: "a"},
				{ID: "r-set", Host: "a.example.test", Path: "/set", Backend: "a", Fields: Fields{RequestHeaders: &WireReqHeaders{
					Set:    [][2]string{{"User-Agent", `a; b # c " ' \ %[src] $host ${x}`}, {"X-Forwarded-Prefix", "/something"}},
					Remove: []string{"Accept-Language", "Cookie"},
				}}},
				{ID: "r-app", Host: "a.example.test", Path: "/app", Backend: "a", Fields: Fields{RequestHeaders: &WireReqHeaders{
					Set: [][2]string{{"X-Script-Name", "/app"}},
				}}},
				{ID: "r-noauth", Host: "a.example.test", Path: "/noauth", Backend: "a", Fields: Fields{RequestHeaders: &WireReqHeaders{
					Remove: []string{"Authorization"},
				}}},
			},
		},
	}
}

func genRequests() []VectorRequest {
	adminHeader := func(userpass string) map[string]string {
		return map[string]string{"Authorization": basicHeader(userpass)}
	}
	want401 := func(reason string) VectorWant {
		return VectorWant{Status: 401, Route: "r-admin", Reason: reason, AbsentUpstream: []string{"authorization"},
			Headers: map[string]string{"www-authenticate": `Basic realm="Private", charset="UTF-8"`, "cache-control": "no-store"}}
	}
	pw := genPassword
	pwReq := func(name, scheme, raw string, h map[string]string, w VectorWant) VectorRequest {
		return VectorRequest{Name: "password/" + name, Group: "rules2_password", Table: "password_root", Scheme: scheme, Host: "a.example.test",
			Method: "GET", Raw: raw, Peer: "127.0.0.1", Headers: h, Repeat: 1, Want: w}
	}
	ok200 := VectorWant{Status: 200, Route: "r-admin", Backend: "a", Upstream: "/admin", AbsentUpstream: []string{"authorization"},
		Headers: map[string]string{"cache-control": "private"}}
	okChild := ok200
	okChild.Upstream = "/admin/x"
	okHex := ok200
	okHex.Upstream = "/%61dmin" // the request target goes to the backend as it was written
	none := map[string]string{}
	rs := []VectorRequest{
		pwReq("none/443", "https", "/admin", none, want401("password")),
		pwReq("other_scheme/443", "https", "/admin", map[string]string{"Authorization": "Bearer abc"}, want401("password")),
		pwReq("wrong/443", "https", "/admin", adminHeader("alice:test-password-9999"), want401("password")),
		pwReq("unknown_user/443", "https", "/admin", adminHeader("carol:"+pw), want401("password")),
		pwReq("other_users_password/443", "https", "/admin", adminHeader("alice:test-password-0002"), want401("password")),
		pwReq("no_colon/443", "https", "/admin", adminHeader("alice"), want401("password")),
		pwReq("bad_base64/443", "https", "/admin", map[string]string{"Authorization": "Basic !!!!"}, want401("password")),
		pwReq("bad_padding/443", "https", "/admin", map[string]string{"Authorization": "Basic YWxpY2U6dGVzdA="}, want401("password")),
		pwReq("long_cred/443", "https", "/admin", adminHeader("alice:"+strings.Repeat("p", 594)), want401("password")),
		pwReq("right/443", "https", "/admin", adminHeader("alice:"+pw), ok200),
		pwReq("right_second_user/443", "https", "/admin", adminHeader("bob:test-password-0002"), ok200),
		pwReq("right_lower_scheme/443", "https", "/admin", map[string]string{"Authorization": "basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+pw))}, ok200),
		pwReq("right_child/443", "https", "/admin/x", adminHeader("alice:"+pw), okChild),
		pwReq("child_none/443", "https", "/admin/x", none, want401("password")),
		pwReq("right_hex_letter/443", "https", "/%61dmin", adminHeader("alice:"+pw), okHex),
		pwReq("hex_letter_none/443", "https", "/%61dmin", none, want401("password")),
		pwReq("longer_name_open/443", "https", "/adminx", none, VectorWant{Status: 200, Route: "r-root", Backend: "b", Upstream: "/adminx"}),
		pwReq("odd_spelling_semicolon/443", "https", "/admin;x=1", none, VectorWant{Status: 400, Reason: "bad_request"}),
		pwReq("odd_spelling_slashes/443", "https", "//admin", adminHeader("alice:"+pw), VectorWant{Status: 400, Reason: "bad_request"}),
		pwReq("plain_http/80", "http", "/admin", adminHeader("alice:"+pw), VectorWant{Status: 308, Location: "https://a.example.test/admin"}),
		pwReq("preemptive_open_route/443", "https", "/", adminHeader("alice:"+pw), VectorWant{Status: 200, Route: "r-root", Backend: "b", Upstream: "/", AbsentUpstream: []string{"authorization"}}),
		pwReq("bearer_open_route/443", "https", "/", map[string]string{"Authorization": "Bearer abc"}, VectorWant{Status: 200, Route: "r-root", Backend: "b", Upstream: "/",
			UpstreamHeaders: map[string]string{"Authorization": "Bearer abc"}}),
	}
	rq := func(name, raw string, h map[string]string, w VectorWant) VectorRequest {
		return VectorRequest{Name: "request_headers/" + name, Group: "rules2_request_headers", Table: "request_headers", Scheme: "https", Host: "a.example.test",
			Method: "GET", Raw: raw, Peer: "127.0.0.1", Headers: h, Repeat: 1, Want: w}
	}
	ok := func(route, up string) VectorWant {
		return VectorWant{Status: 200, Route: route, Backend: "a", Upstream: up}
	}
	w := ok("r-set", "/set")
	w.UpstreamHeaders = map[string]string{"X-Forwarded-Prefix": "/something", "User-Agent": `a; b # c " ' \ %[src] $host ${x}`}
	w.AbsentUpstream = []string{"cookie", "accept-language"}
	rs = append(rs, rq("set_and_remove/443", "/set", map[string]string{"User-Agent": "visitor", "X-Forwarded-Prefix": "/evil", "Cookie": "s=1", "Accept-Language": "de"}, w))
	w = ok("r-plain", "/")
	w.AbsentUpstream = []string{"x-forwarded-prefix", "x-script-name", "x-forwarded-port", "x-forwarded-ssl", "front-end-https"}
	rs = append(rs, rq("untrusted_stripped/443", "/", map[string]string{"X-Forwarded-Prefix": "/evil", "X-Script-Name": "/evil", "X-Forwarded-Port": "1", "X-Forwarded-Ssl": "on", "Front-End-Https": "on"}, w))
	w = ok("r-plain", "/")
	w.UpstreamHeaders = map[string]string{"Accept-Language": "de", "Cookie": "s=1", "User-Agent": "visitor", "Referer": "https://a.example.test/x"}
	rs = append(rs, rq("pass_by_default/443", "/", map[string]string{"Accept-Language": "de", "Cookie": "s=1", "User-Agent": "visitor", "Referer": "https://a.example.test/x"}, w))
	w = ok("r-app", "/app")
	w.UpstreamHeaders = map[string]string{"X-Script-Name": "/app"}
	rs = append(rs, rq("script_name_set/443", "/app", map[string]string{"X-Script-Name": "/evil"}, w))
	w = ok("r-noauth", "/noauth")
	w.AbsentUpstream = []string{"authorization"}
	rs = append(rs, rq("authorization_removed/443", "/noauth", map[string]string{"Authorization": "Bearer abc"}, w))
	w = ok("r-set", "/set/x")
	w.UpstreamHeaders = map[string]string{"X-Forwarded-Prefix": "/something"}
	rs = append(rs, rq("prefix_route_child/443", "/set/x", map[string]string{"X-Forwarded-Prefix": "/evil"}, w))
	for i := range rs {
		if rs[i].Want.Headers == nil {
			rs[i].Want.Headers = map[string]string{}
		}
		// Every password request says the backend never sees Authorization
		// (S10), but the one that shows a Bearer header passing.
		if q := &rs[i]; q.Group == "rules2_password" && q.Want.UpstreamHeaders["Authorization"] == "" && !slices.Contains(q.Want.AbsentUpstream, "authorization") {
			q.Want.AbsentUpstream = append(q.Want.AbsentUpstream, "authorization")
		}
		if rs[i].Want.Absent == nil {
			rs[i].Want.Absent = []string{}
		}
	}
	return rs
}

func TestGenerateVectors(t *testing.T) {
	if !*update {
		t.Skip("run with -update to regenerate testdata/rules15f.json")
	}
	const path = "testdata/rules15f.json"
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := readDoc(t, old)
	doc = setDoc(doc, "version", VectorsVersion)

	accept, refuse := genRefuseAccept()
	own := func(m map[string]json.RawMessage) bool { return strings.HasPrefix(rawString(m["name"]), "p15f2_") }
	merge := func(key string, own func(map[string]json.RawMessage) bool, add []any) {
		kept := keepElems(t, getDoc(doc, key), own)
		var all []any
		for _, k := range kept {
			all = append(all, k)
		}
		doc = setDoc(doc, key, append(all, add...))
	}
	var accAny, refAny []any
	for _, a := range accept {
		accAny = append(accAny, a)
	}
	for _, r := range refuse {
		refAny = append(refAny, r)
	}
	merge("accept", own, accAny)
	merge("refuse", own, refAny)
	var reqAny []any
	for _, q := range genRequests() {
		reqAny = append(reqAny, q)
	}
	merge("requests", func(m map[string]json.RawMessage) bool { return strings.HasPrefix(rawString(m["group"]), "rules2_") }, reqAny)

	// The tables: those of round 15f-2 are replaced as a whole.
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(getDoc(doc, "tables"), &tables); err != nil {
		t.Fatal(err)
	}
	order := orderedKeys(getDoc(doc, "tables"))
	newTables := passwordTables()
	for _, name := range sortedKeys(newTables) {
		tb := newTables[name]
		tables[name] = marshalNoEscape(tb)
		found := false
		for _, k := range order {
			found = found || k == name
		}
		if !found {
			order = append(order, name)
		}
	}
	var tb bytes.Buffer
	tb.WriteByte('{')
	for i, k := range order {
		if i > 0 {
			tb.WriteByte(',')
		}
		fmt.Fprintf(&tb, "%q:%s", k, compactRaw(tables[k]))
	}
	tb.WriteByte('}')
	doc = setDoc(doc, "tables", json.RawMessage(tb.Bytes()))

	doc = setDoc(doc, "basic", genBasic())
	doc = setDoc(doc, "auth_id", genAuthIDs())
	doc = setDoc(doc, "auth_hash", genAuthHashes())
	doc = setDoc(doc, "client_key", genClientKeys())
	doc = setDoc(doc, "window", genWindows())
	doc = setDoc(doc, "cookie", genCookies())
	doc = setDoc(doc, "cache", genCaches())

	out := writeDoc(doc)
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(out)
	t.Logf("VectorsSHA256 = %q", hex.EncodeToString(sum[:]))
}
