package pathrule

// The generator of the vectors added in rounds 15f-2 and 15f-3 (versions 2
// and 3 of testdata/rules15f.json; 15f-3 adds the list "case", the table
// "case_hosts" and the group rules3_case). Run it with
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

// Round 15f-3 (version 3): a guarded path in another case. The expected
// values are written out by hand, never computed with CaseShadowed.

func genCases() []CaseVector {
	admin := []GuardPath{{Path: "/admin"}}
	login := []GuardPath{{Path: "/login", Exact: true}}
	ab := GuardPath{Path: "/a/b"}
	a := GuardPath{Path: "/a"}
	c := func(name string, g []GuardPath, key string, matched int, want bool, path string) CaseVector {
		return CaseVector{Name: "case_" + name, Guards: g, Key: key, MatchedLen: matched, Want: want, WantPath: path}
	}
	return []CaseVector{
		c("prefix_upper", admin, "/ADMIN", 0, true, "/admin"),
		c("prefix_mixed_child", admin, "/Admin/users", 0, true, "/admin"),
		c("prefix_as_written", admin, "/admin", 6, false, ""),
		c("prefix_child_as_written", admin, "/admin/x", 6, false, ""),
		c("prefix_longer_name", admin, "/ADMINX", 0, false, ""),
		c("prefix_unrelated", admin, "/other", 0, false, ""),
		c("written_route_as_long_as_guard", admin, "/Admin/x", 6, false, ""),
		c("written_route_longer_than_guard", admin, "/Admin/x/y", 8, false, ""),
		c("root_guard_only_matched", []GuardPath{{}}, "/ADMIN", 0, false, ""),
		c("root_guard_only_nothing_matched", []GuardPath{{}}, "", -1, false, ""),
		c("no_route_matches", admin, "/ADMIN", -1, true, "/admin"),
		c("no_route_matches_as_written", admin, "/admin", -1, false, ""),
		c("exact_upper", login, "/LOGIN", 0, true, "/login"),
		c("exact_as_written", login, "/login", 0, false, ""),
		c("exact_child_is_not_covered", login, "/LOGIN/x", 0, false, ""),
		c("nested_below_written_match", []GuardPath{ab}, "/A/B", 2, true, "/a/b"),
		c("nested_child_below_written_match", []GuardPath{ab}, "/A/b/x", 2, true, "/a/b"),
		c("nested_written_match_as_long", []GuardPath{ab}, "/a/B", 4, false, ""),
		c("first_guard_in_order", []GuardPath{ab, a}, "/A/B", 0, true, "/a/b"),
		c("first_guard_in_order_reversed", []GuardPath{a, ab}, "/A/B", 0, true, "/a"),
		c("shorter_guard_than_match_skipped", []GuardPath{a, ab}, "/A/B", 2, true, "/a/b"),
		c("non_ascii_is_bytes", admin, "/Ädmin", 0, false, ""),
		c("non_ascii_inside_ascii_guard", []GuardPath{{Path: "/caf"}}, "/CAFÉ", 0, false, ""),
		c("empty_list", nil, "/ADMIN", 0, false, ""),
		// The wider fold: the letters whose case mapping gives an ASCII letter.
		c("fold_dotted_capital_i", admin, "/adm\xc4\xb0n", 0, true, "/admin"),
		c("fold_dotless_i", admin, "/adm\xc4\xb1n", 0, true, "/admin"),
		c("fold_kelvin", []GuardPath{{Path: "/kiosk"}}, "/\xe2\x84\xaaiosk", 0, true, "/kiosk"),
		c("fold_long_s", []GuardPath{{Path: "/users"}}, "/u\xc5\xbfers", 0, true, "/users"),
		c("fold_long_s_child", []GuardPath{{Path: "/users"}}, "/U\xc5\xbfers/1", 0, true, "/users"),
		c("fold_exact_kelvin", []GuardPath{{Path: "/kiosk", Exact: true}}, "/\xe2\x84\xaaiosk", 0, true, "/kiosk"),
		c("fold_exact_kelvin_child", []GuardPath{{Path: "/kiosk", Exact: true}}, "/\xe2\x84\xaaiosk/x", 0, false, ""),
		c("fold_shorter_than_written", admin, "/adm\xc4\xb0n/x", 0, true, "/admin"),
		c("fold_other_dotted_letter", admin, "/adm\xc4\xb2n", 0, false, ""),
		c("fold_sharp_s_is_not_folded", []GuardPath{{Path: "/strasse"}}, "/stra\xc3\x9fe", 0, false, ""),
		c("fold_written_match_as_long", admin, "/adm\xc4\xb0n", 6, false, ""),
		// A guard written with a capital letter: the guard's own path is folded
		// too (the half of the rule that no lower-case guard holds).
		c("guard_written_upper_request_lower", []GuardPath{{Path: "/Admin"}}, "/admin", 0, true, "/Admin"),
		c("guard_written_upper_as_written", []GuardPath{{Path: "/Admin"}}, "/Admin", 0, false, ""),
		c("exact_guard_written_upper_request_upper", []GuardPath{{Path: "/Login", Exact: true}}, "/LOGIN", 0, true, "/Login"),
		// An exact and a prefix guard on one path.
		c("exact_and_prefix_same_path", []GuardPath{{Path: "/admin", Exact: true}, {Path: "/admin"}}, "/ADMIN/x", 0, true, "/admin"),
	}
}

// caseTable has one host per scenario, so that one table serves the group.
func caseTables() map[string]VectorTable {
	deny := []string{"203.0.113.0/24"} // a range no test peer is in: the guard never refuses a peer, it only guards
	host := func(h string, guarded bool) VectorHost {
		return VectorHost{Host: h, TLS: "self-signed", Guarded: guarded}
	}
	route := func(id, h, path, backend string, f Fields, guards bool) VectorRoute {
		return VectorRoute{ID: id, Host: h, Path: path, Backend: backend, Guards: guards, Fields: f}
	}
	guard := Fields{Deny: deny}
	exactGuard := Fields{Exact: true, Deny: deny}
	return map[string]VectorTable{
		"case_hosts": {
			Hosts: []VectorHost{
				host("prefix.example.test", true), host("exact.example.test", true), host("twin.example.test", true),
				host("rootonly.example.test", true), host("open.example.test", false), host("nested.example.test", true),
				host("noroot.example.test", true), host("fold.example.test", true),
				host("capital.example.test", true), host("stack.example.test", true), host("both.example.test", true),
			},
			Routes: []VectorRoute{
				route("r-prefix-root", "prefix.example.test", "", "b", Fields{}, false),
				route("r-prefix-admin", "prefix.example.test", "/admin", "a", guard, true),
				route("r-prefix-public", "prefix.example.test", "/admin/public", "c", Fields{AllowSet: true}, false),
				route("r-exact-root", "exact.example.test", "", "b", Fields{}, false),
				route("r-exact-login", "exact.example.test", "/login", "a", exactGuard, true),
				route("r-twin-root", "twin.example.test", "", "b", Fields{}, false),
				route("r-twin-admin", "twin.example.test", "/admin", "a", guard, true),
				route("r-twin-written", "twin.example.test", "/Admin", "c", Fields{}, false),
				route("r-rootonly-root", "rootonly.example.test", "", "b", guard, true),
				route("r-open-root", "open.example.test", "", "b", Fields{}, false),
				route("r-open-admin", "open.example.test", "/admin", "a", Fields{}, false),
				route("r-nested-root", "nested.example.test", "", "b", Fields{}, false),
				route("r-nested-short", "nested.example.test", "/A", "c", Fields{}, false),
				route("r-nested-ab", "nested.example.test", "/a/b", "a", guard, true),
				route("r-noroot-admin", "noroot.example.test", "/admin", "a", guard, true),
				route("r-fold-root", "fold.example.test", "", "b", Fields{}, false),
				route("r-fold-kiosk", "fold.example.test", "/kiosk", "a", guard, true),
				route("r-fold-users", "fold.example.test", "/users", "a", guard, true),
				route("r-fold-strasse", "fold.example.test", "/strasse", "a", guard, true),
				// Guards written with a capital letter.
				route("r-capital-root", "capital.example.test", "", "b", Fields{}, false),
				route("r-capital-admin", "capital.example.test", "/Admin", "a", guard, true),
				route("r-capital-login", "capital.example.test", "/Login", "c", exactGuard, true),
				// A guard below a guard.
				route("r-stack-root", "stack.example.test", "", "b", Fields{}, false),
				route("r-stack-a", "stack.example.test", "/a", "a", guard, true),
				route("r-stack-ab", "stack.example.test", "/a/b", "c", guard, true),
				// An exact and a prefix guard on one path.
				route("r-both-root", "both.example.test", "", "b", Fields{}, false),
				route("r-both-prefix", "both.example.test", "/admin", "a", guard, true),
				route("r-both-exact", "both.example.test", "/admin", "c", exactGuard, true),
			},
		},
		// A route the core closed: sent with guards true, no backend and no
		// rule field at all, so it answers 503 as written and the proxy must
		// not derive the guard from the fields (the flag is decided from the
		// rule before any closing).
		"case_closed": {
			Hosts: []VectorHost{host("closed.example.test", true)},
			Routes: []VectorRoute{
				route("r-closed-root", "closed.example.test", "", "b", Fields{}, false),
				route("r-closed-admin", "closed.example.test", "/admin", "", Fields{}, true),
			},
		},
	}
}

func genCaseRequests() []VectorRequest {
	q := func(name, host, raw string, w VectorWant) VectorRequest {
		if w.Headers == nil {
			w.Headers = map[string]string{}
		}
		if w.Absent == nil {
			w.Absent = []string{}
		}
		table := "case_hosts"
		if host == "closed" {
			table = "case_closed"
		}
		return VectorRequest{Name: "case/" + name + "/443", Group: "rules3_case", Table: table, Scheme: "https", Host: host + ".example.test",
			Method: "GET", Raw: raw, Peer: "127.0.0.1", Headers: map[string]string{}, Repeat: 1, Want: w}
	}
	bad := func(route string) VectorWant { return VectorWant{Status: 400, Route: route, Reason: "bad_request"} }
	ok := func(route, backend, up string) VectorWant {
		return VectorWant{Status: 200, Route: route, Backend: backend, Upstream: up}
	}
	return []VectorRequest{
		// A prefix guard on /admin, a route of / and a child that opens a path.
		q("prefix_upper", "prefix", "/ADMIN", bad("r-prefix-root")),
		q("prefix_mixed_child", "prefix", "/Admin/users", bad("r-prefix-root")),
		q("prefix_encoded_letter", "prefix", "/%41dmin", bad("r-prefix-root")),
		q("prefix_upper_slash", "prefix", "/ADMIN/", bad("r-prefix-root")),
		q("prefix_as_written", "prefix", "/admin", ok("r-prefix-admin", "a", "/admin")),
		q("prefix_child_as_written", "prefix", "/admin/x", ok("r-prefix-admin", "a", "/admin/x")),
		q("prefix_longer_name", "prefix", "/ADMINX", ok("r-prefix-root", "b", "/ADMINX")),
		q("prefix_unrelated", "prefix", "/other", ok("r-prefix-root", "b", "/other")),
		q("prefix_opened_child", "prefix", "/admin/public", ok("r-prefix-public", "c", "/admin/public")),
		q("prefix_opened_child_upper_tail", "prefix", "/admin/PUBLIC", ok("r-prefix-admin", "a", "/admin/PUBLIC")),
		q("prefix_opened_child_upper_head", "prefix", "/ADMIN/public", bad("r-prefix-root")),
		q("prefix_non_ascii", "prefix", "/%C3%84dmin", ok("r-prefix-root", "b", "/%C3%84dmin")),
		// An exact guard on /login.
		q("exact_as_written", "exact", "/login", ok("r-exact-login", "a", "/login")),
		q("exact_upper", "exact", "/LOGIN", bad("r-exact-root")),
		q("exact_upper_slash", "exact", "/LOGIN/", bad("r-exact-root")),
		q("exact_upper_child", "exact", "/LOGIN/x", ok("r-exact-root", "b", "/LOGIN/x")),
		q("exact_child", "exact", "/login/x", ok("r-exact-root", "b", "/login/x")),
		// Two routes that differ only in case: /Admin is written, unguarded.
		q("twin_written_case", "twin", "/Admin/x", ok("r-twin-written", "c", "/Admin/x")),
		q("twin_written_case_exact_path", "twin", "/Admin", ok("r-twin-written", "c", "/Admin")),
		q("twin_upper", "twin", "/ADMIN", bad("r-twin-root")),
		q("twin_guard", "twin", "/admin", ok("r-twin-admin", "a", "/admin")),
		// A guard on / alone: nothing is refused.
		q("rootonly_upper", "rootonly", "/ADMIN", ok("r-rootonly-root", "b", "/ADMIN")),
		q("rootonly_mixed_child", "rootonly", "/Admin/x", ok("r-rootonly-root", "b", "/Admin/x")),
		// A host without a guard is not touched.
		q("open_upper", "open", "/ADMIN", ok("r-open-root", "b", "/ADMIN")),
		q("open_as_written", "open", "/admin", ok("r-open-admin", "a", "/admin")),
		// A guard nested below a longer, unguarded match.
		q("nested_upper", "nested", "/A/B", bad("r-nested-short")),
		q("nested_upper_child", "nested", "/A/b/x", bad("r-nested-short")),
		q("nested_lower_prefix_upper_tail", "nested", "/a/B", bad("r-nested-root")),
		q("nested_as_written", "nested", "/a/b", ok("r-nested-ab", "a", "/a/b")),
		q("nested_other_below_written", "nested", "/A/c", ok("r-nested-short", "c", "/A/c")),
		// A host with a guard and no route of /.
		q("noroot_upper", "noroot", "/ADMIN", bad("")),
		q("noroot_as_written", "noroot", "/admin", ok("r-noroot-admin", "a", "/admin")),
		q("noroot_other", "noroot", "/other", VectorWant{Status: 404}),
		// The wider fold, and a letter that must not be folded.
		q("prefix_dotted_capital_i", "prefix", "/adm%C4%B0n", bad("r-prefix-root")),
		q("prefix_dotless_i", "prefix", "/adm%C4%B1n", bad("r-prefix-root")),
		q("fold_kelvin", "fold", "/%E2%84%AAiosk", bad("r-fold-root")),
		q("fold_long_s", "fold", "/u%C5%BFers", bad("r-fold-root")),
		q("fold_long_s_child", "fold", "/U%C5%BFers/1", bad("r-fold-root")),
		q("fold_kiosk_as_written", "fold", "/kiosk", ok("r-fold-kiosk", "a", "/kiosk")),
		q("fold_sharp_s_byte", "fold", "/stra%DFe", ok("r-fold-root", "b", "/stra%DFe")),
		q("fold_sharp_s_utf8", "fold", "/stra%C3%9Fe", ok("r-fold-root", "b", "/stra%C3%9Fe")),
		q("fold_sharp_s_upper", "fold", "/STRASSE", bad("r-fold-root")),
		// Lower-case hex of the same letter, beside the guard on /admin.
		q("prefix_dotted_capital_i_lower_hex", "prefix", "/adm%c4%b0n", bad("r-prefix-root")),
		// A fold letter with a trailing slash.
		q("fold_long_s_slash", "fold", "/u%C5%BFers/", bad("r-fold-root")),
		// Guards written with a capital letter: /Admin (prefix) and /Login (exact).
		q("capital_lower", "capital", "/admin", bad("r-capital-root")),
		q("capital_upper", "capital", "/ADMIN", bad("r-capital-root")),
		q("capital_as_written", "capital", "/Admin", ok("r-capital-admin", "a", "/Admin")),
		q("capital_lower_child", "capital", "/admin/x", bad("r-capital-root")),
		q("capital_child_as_written", "capital", "/Admin/x", ok("r-capital-admin", "a", "/Admin/x")),
		q("capital_exact_lower", "capital", "/login", bad("r-capital-root")),
		q("capital_exact_upper_slash", "capital", "/LOGIN/", bad("r-capital-root")),
		q("capital_exact_as_written", "capital", "/Login", ok("r-capital-login", "c", "/Login")),
		// A guard below a guard: the longer one refuses what the shorter one matches as written.
		q("stack_upper_head", "stack", "/A/b", bad("r-stack-root")),
		q("stack_upper_tail", "stack", "/a/B", bad("r-stack-a")),
		q("stack_upper_both", "stack", "/A/B", bad("r-stack-root")),
		q("stack_as_written", "stack", "/a/b", ok("r-stack-ab", "c", "/a/b")),
		q("stack_short_as_written", "stack", "/a/c", ok("r-stack-a", "a", "/a/c")),
		// An exact and a prefix guard on one path.
		q("both_upper", "both", "/ADMIN", bad("r-both-root")),
		q("both_upper_child", "both", "/ADMIN/x", bad("r-both-root")),
		q("both_exact_as_written", "both", "/admin", ok("r-both-exact", "c", "/admin")),
		q("both_prefix_as_written", "both", "/admin/x", ok("r-both-prefix", "a", "/admin/x")),
		// A closed guarding route still guards.
		q("closed_as_written", "closed", "/admin", VectorWant{Status: 503, Route: "r-closed-admin", Reason: "no_backend"}),
		q("closed_child_as_written", "closed", "/admin/x", VectorWant{Status: 503, Route: "r-closed-admin", Reason: "no_backend"}),
		q("closed_upper", "closed", "/ADMIN", bad("r-closed-root")),
		q("closed_mixed_child", "closed", "/Admin/x", bad("r-closed-root")),
		q("closed_other", "closed", "/other", ok("r-closed-root", "b", "/other")),
	}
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
	for _, q := range genCaseRequests() {
		reqAny = append(reqAny, q)
	}
	merge("requests", func(m map[string]json.RawMessage) bool {
		g := rawString(m["group"])
		return strings.HasPrefix(g, "rules2_") || strings.HasPrefix(g, "rules3_")
	}, reqAny)

	// The tables: those of round 15f-2 are replaced as a whole.
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(getDoc(doc, "tables"), &tables); err != nil {
		t.Fatal(err)
	}
	order := orderedKeys(getDoc(doc, "tables"))
	newTables := passwordTables()
	for name, tb := range caseTables() {
		newTables[name] = tb
	}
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
	doc = setDoc(doc, "case", genCases())

	out := writeDoc(doc)
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(out)
	t.Logf("VectorsSHA256 = %q", hex.EncodeToString(sum[:]))
}
