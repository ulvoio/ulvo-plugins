package pathrule

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestClientKeys(t *testing.T) {
	for _, c := range []struct{ peer, k64, k48 string }{
		{"192.0.2.7", "c0000207", ""},
		{"::ffff:192.0.2.7", "c0000207", ""},
		{"::ffff:c000:207", "c0000207", ""},
		{"0.0.0.0", "00000000", ""},
		{"203.0.113.255", "cb0071ff", ""},
		{"2001:db8:1:2:3::9", "20010db800010002", "20010db80001"},
		{"2001:db8:1:2:ffff:ffff:ffff:ffff", "20010db800010002", "20010db80001"}, // same /64
		{"2001:db8:1:3::1", "20010db800010003", "20010db80001"},                  // next /64, same /48
		{"2001:db8:2:2::1", "20010db800020002", "20010db80002"},                  // another /48
		{"2001:db8:1:2::9%eth0", "20010db800010002", "20010db80001"},             // zone dropped
		{"64:ff9b::192.0.2.7", "0064ff9b00000000", "0064ff9b0000"},               // not v4-mapped
		{"::1", "0000000000000000", "000000000000"},
	} {
		k64, k48 := ClientKeys(netip.MustParseAddr(c.peer))
		if k64 != c.k64 || k48 != c.k48 {
			t.Errorf("%s: %q %q, want %q %q", c.peer, k64, k48, c.k64, c.k48)
		}
	}
	if a, b := ClientKeys(netip.Addr{}); a != "" || b != "" {
		t.Errorf("the zero address gave %q %q", a, b)
	}
	// 65,536 /64s of one /48 share its key, and no two /64s share a /64 key.
	k64s := map[string]bool{}
	for i := 0; i < 300; i++ {
		a := netip.MustParseAddr("2001:db8:1::").As16()
		a[6], a[7] = byte(i>>8), byte(i)
		k64, k48 := ClientKeys(netip.AddrFrom16(a))
		if k48 != "20010db80001" || k64s[k64] {
			t.Fatalf("i=%d: %s %s", i, k64, k48)
		}
		k64s[k64] = true
	}
}

func TestWindow(t *testing.T) {
	for _, c := range []struct {
		unix    int64
		per     int
		n       int64
		retryAf int
	}{
		{1764547259, 60, 29409120, 1}, {1764547260, 60, 29409121, 60}, {1764547261, 60, 29409121, 59},
		{1764547200, 60, 29409120, 60}, {0, 60, 0, 60}, {59, 60, 0, 1}, {60, 60, 1, 60},
		{1764547259, 1, 1764547259, 1}, {5, 1, 5, 1},
		{-1, 60, -1, 1}, {-60, 60, -1, 60}, {-61, 60, -2, 1},
		{10, 0, 0, 0}, {10, -5, 0, 0},
	} {
		if n, r := Window(c.unix, c.per); n != c.n || r != c.retryAf {
			t.Errorf("Window(%d, %d) = %d, %d; want %d, %d", c.unix, c.per, n, r, c.n, c.retryAf)
		}
	}
	for per := 1; per <= 60; per += 59 {
		for u := int64(1000); u < 1200; u++ {
			if _, r := Window(u, per); r < 1 || r > per {
				t.Fatalf("Window(%d, %d): retry %d out of 1..%d", u, per, r, per)
			}
		}
	}
}

func TestParseRate(t *testing.T) {
	for in, want := range map[string][3]int{
		"1/s": {1, 1, 0}, "100/m": {100, 60, 0}, "100000/m": {100000, 60, 0}, "99999/s": {99999, 1, 0}, "off": {0, 0, 1},
	} {
		n, per, off, err := ParseRate(in)
		if err != nil || n != want[0] || per != want[1] || off != (want[2] == 1) {
			t.Errorf("ParseRate(%q) = %d %d %v %v", in, n, per, off, err)
		}
	}
	for _, in := range []string{
		"", "0/s", "100001/s", "100001/m", "1/h", "1/d", "1/", "/s", "s", "1", "1/S", "1/M", "OFF", "Off", " off", "off ", "-1/s", "+1/s", "01/s",
		"1.5/s", "1 /s", "1/ s", "1/s ", "1/s\n", "1/m/s", "١/s", "1000000/s", "0x10/s", "1e3/m", "off/s",
	} {
		if n, per, off, err := ParseRate(in); err == nil {
			t.Errorf("ParseRate(%q) = %d %d %v, want an error", in, n, per, off)
		}
	}
}

func TestCacheControlPrivate(t *testing.T) {
	for _, c := range []struct {
		in      string
		present bool
		out     string
	}{
		{"public, max-age=600", true, "max-age=600, private"},
		{"", false, "private"},
		{"ignored", false, "private"},
		{"", true, "private"},
		{"   ", true, "private"},
		{"private", true, "private"},
		{"PRIVATE", true, "PRIVATE"},
		{"no-store", true, "no-store"},
		{"No-Store, public", true, "No-Store"},
		{"public, s-maxage=60, max-age=10", true, "max-age=10, private"},
		{"S-MaxAge=60", true, "private"},
		{"public", true, "private"},
		{"PUBLIC, max-age=5", true, "max-age=5, private"},
		{"no-cache", true, "no-cache, private"},
		{"private, max-age=60", true, "private, max-age=60"},
		{"max-age=60,private", true, "max-age=60, private"},
		{" public ,  max-age=60 ", true, "max-age=60, private"},
		{`private="Set-Cookie"`, true, `private="Set-Cookie", private`},
		{`no-cache="a, b", public`, true, `no-cache="a, b", private`},
		{`x="a\", public", public`, true, `x="a\", public", private`},
		{"public,,max-age=1", true, "max-age=1, private"},
		{"no-store=x", true, "no-store=x, private"},
	} {
		if got := CacheControlPrivate(c.in, c.present); got != c.out {
			t.Errorf("CacheControlPrivate(%q, %v) = %q, want %q", c.in, c.present, got, c.out)
		}
		// The rule is idempotent and never leaves public or s-maxage.
		again := CacheControlPrivate(c.out, true)
		if again != c.out && !(c.out == "private" && again == "private") {
			t.Errorf("%q: applied twice gives %q", c.in, again)
		}
	}
}

func TestCookieFlags(t *testing.T) {
	secure, httpOnly := Cookies{Secure: true}, Cookies{HTTPOnly: true}
	all := Cookies{Secure: true, HTTPOnly: true, SameSite: "lax"}
	long := "big=" + strings.Repeat("x", 5*1024) + "; Path=/"
	for _, c := range []struct {
		line string
		f    Cookies
		out  string
		ok   bool
	}{
		{"id=secure; Path=/", secure, "id=secure; Path=/; Secure", true}, // the value "secure" is no attribute
		{"id=1;\tPath=/", httpOnly, "id=1;\tPath=/; HttpOnly", true},
		{"id=1; Path=/", all, "id=1; Path=/; Secure; HttpOnly; SameSite=Lax", true},
		{"id=1", all, "id=1; Secure; HttpOnly; SameSite=Lax", true},
		{"id=1", Cookies{SameSite: "strict"}, "id=1; SameSite=Strict", true},
		{"id=1", Cookies{Secure: true, SameSite: "none"}, "id=1; Secure; SameSite=None", true},
		{"id=1; Secure", secure, "id=1; Secure", true},
		{"id=1; SECURE", secure, "id=1; SECURE", true},
		{"id=1; secure=x", secure, "id=1; secure=x", true},
		{"id=1; \tsecure \t; Path=/", secure, "id=1; \tsecure \t; Path=/", true},
		{"id=1; httponly", httpOnly, "id=1; httponly", true},
		{"id=1; samesite=Strict", all, "id=1; samesite=Strict; Secure; HttpOnly", true},
		{"id=1; SameSite=Lax; SameSite=None", Cookies{SameSite: "strict"}, "id=1; SameSite=Lax; SameSite=None", true}, // duplicates kept
		{"id=1; Secure; Secure", secure, "id=1; Secure; Secure", true},
		{"id=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT", secure, "id=1; Expires=Wed, 21 Oct 2015 07:28:00 GMT; Secure", true},
		{"id=1; Path=/", Cookies{}, "id=1; Path=/", true},
		{"id=a=b; Path=/", secure, "id=a=b; Path=/; Secure", true},
		{"id=; Path=/", secure, "id=; Path=/; Secure", true},
		{"id=1; Secure-Not=1", secure, "id=1; Secure-Not=1; Secure", true},
		{"id=1; Path=/Secure", secure, "id=1; Path=/Secure; Secure", true},
		{long, all, long + "; Secure; HttpOnly; SameSite=Lax", true},
		{"id=1; Path=/\tx", secure, "id=1; Path=/\tx; Secure", true}, // TAB is allowed anywhere
		{"garbage", secure, "", false},
		{"", secure, "", false},
		{"; id=1", secure, "", false},
		{"Secure; id=1", secure, "", false}, // an attribute in first place is no pair
		{"id=1; Path=/\r", secure, "", false},
		{"id=1\nX: y", secure, "", false},
		{"id=1; \x00", secure, "", false},
		{"id=1; \x1f", secure, "", false},
		{"id=1; \x7f", secure, "", false},
		{"id=1; \x01Secure", secure, "", false},
	} {
		out, ok := CookieFlags(c.line, c.f)
		if out != c.out || ok != c.ok {
			t.Errorf("CookieFlags(%q, %+v) = %q, %v; want %q, %v", clip(c.line), c.f, clip(out), ok, clip(c.out), c.ok)
		}
	}
}

func TestRequestHeaderLists(t *testing.T) {
	if len(RequestHeaderNames) != 15 {
		t.Errorf("%d names, the design says 15", len(RequestHeaderNames))
	}
	seen := map[string]bool{}
	for _, n := range RequestHeaderNames {
		l := strings.ToLower(n.Name)
		if seen[l] || ClosedRequestHeader(n.Name) {
			t.Errorf("%s is twice on the list or also closed", n.Name)
		}
		seen[l] = true
		if !headerName(n.Name) || n.Name[0] < 'A' || n.Name[0] > 'Z' {
			t.Errorf("%s is not canonical", n.Name)
		}
		if h, ok := RequestHeaderName(strings.ToUpper(n.Name)); !ok || h.Name != n.Name {
			t.Errorf("%s not found in upper case", n.Name)
		}
		if (n.Mode == RemoveOnly) && n.Default != DefaultPass {
			t.Errorf("%s: remove-only names pass by default", n.Name)
		}
	}
	// The closed list: lower case, no name twice, none on the list, "origin" in it.
	closedSeen := map[string]bool{}
	for _, n := range ClosedRequestHeaders {
		if n != strings.ToLower(n) || closedSeen[n] || seen[n] {
			t.Errorf("closed list: %s", n)
		}
		closedSeen[n] = true
		for _, v := range []string{n, strings.ToUpper(n), strings.ToUpper(n[:1]) + n[1:]} {
			if !ClosedRequestHeader(v) {
				t.Errorf("%s not closed", v)
			}
		}
	}
	if !closedSeen["origin"] {
		t.Error("origin must be closed")
	}
	for _, n := range []string{"Ulvo-Route", "ULVO-x", "ulvo-", "Sec-WebSocket-Key", "sec-websocket-", "SEC-WEBSOCKET-PROTOCOL"} {
		if !ClosedRequestHeader(n) {
			t.Errorf("%s is not closed", n)
		}
	}
	if ClosedRequestHeader("X-Custom") || ClosedRequestHeader("User-Agent") || ClosedRequestHeader("ulvo") || ClosedRequestHeader("Sec-WebSocket") {
		t.Error("an open name is closed")
	}
	// Every name the proxies refuse from a visitor (the core's UntrustedHeaders)
	// is either on the list (as a removed-by-default name) or closed. The slice
	// is copied here because pathrule imports nothing of the core; the core's own
	// test holds the two lists together.
	untrusted := []string{
		"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server",
		"X-Forwarded-Prefix", "X-Forwarded-Ssl", "X-Forwarded-Scheme", "Front-End-Https", "X-Real-Ip", "True-Client-Ip",
		"X-Client-Ip", "X-Original-Url", "X-Rewrite-Url", "X-Originating-Ip", "X-Request-Id", "X-Script-Name",
	}
	for _, u := range untrusted {
		h, on := RequestHeaderName(u)
		if on == ClosedRequestHeader(u) || on && h.Default != DefaultRemove {
			t.Errorf("%s: on list %v, closed %v", u, on, ClosedRequestHeader(u))
		}
	}
	// The removed-by-default names are exactly the five of the design.
	var removed []string
	for _, n := range RequestHeaderNames {
		if n.Default == DefaultRemove {
			removed = append(removed, n.Name)
		}
	}
	if !slices.Equal(removed, []string{"X-Forwarded-Prefix", "X-Forwarded-Port", "X-Forwarded-Ssl", "Front-End-Https", "X-Script-Name"}) {
		t.Errorf("removed by default: %v", removed)
	}
}

func rh(set map[string]string, remove ...string) *ReqHeaders {
	return &ReqHeaders{Set: set, Remove: remove}
}

func TestRuleCheckRound15f2Keys(t *testing.T) {
	zero, big, neg, mx := 0, 10001, -1, 10000
	for name, tc := range map[string]struct {
		r     Rule
		field string
	}{
		"rate ok":                   {Rule{Rate: "100/m"}, ""},
		"rate off":                  {Rule{Rate: "off"}, ""},
		"rate bad":                  {Rule{Rate: "100/h"}, "rate"},
		"rate over":                 {Rule{Rate: "100001/s"}, "rate"},
		"max_requests 0":            {Rule{MaxRequests: &zero}, ""},
		"max_requests 10000":        {Rule{MaxRequests: &mx}, ""},
		"max_requests 10001":        {Rule{MaxRequests: &big}, "max_requests"},
		"max_requests negative":     {Rule{MaxRequests: &neg}, "max_requests"},
		"cookies empty":             {Rule{Cookies: &Cookies{}}, ""},
		"cookies all":               {Rule{Cookies: &Cookies{Secure: true, HTTPOnly: true, SameSite: "none"}}, ""},
		"samesite none no secure":   {Rule{Cookies: &Cookies{SameSite: "none"}}, "cookies.same_site"},
		"samesite upper":            {Rule{Cookies: &Cookies{SameSite: "Lax"}}, "cookies.same_site"},
		"samesite junk":             {Rule{Cookies: &Cookies{SameSite: "x"}}, "cookies.same_site"},
		"headers empty":             {Rule{RequestHeaders: &ReqHeaders{}}, ""},
		"headers set remove":        {Rule{RequestHeaders: rh(map[string]string{"x-forwarded-prefix": "/a"}, "Cookie", "authorization")}, ""},
		"headers not listed":        {Rule{RequestHeaders: rh(map[string]string{"X-Custom": "a"})}, "request_headers.set"},
		"headers remove not listed": {Rule{RequestHeaders: rh(nil, "X-Custom")}, "request_headers.remove"},
		"headers remove-only set":   {Rule{RequestHeaders: rh(map[string]string{"Cookie": "a"})}, "request_headers.set"},
		"headers authorization set": {Rule{RequestHeaders: rh(map[string]string{"authorization": "a"})}, "request_headers.set"},
		"headers origin":            {Rule{RequestHeaders: rh(nil, "Origin")}, "request_headers.remove"},
		"headers origin set":        {Rule{RequestHeaders: rh(map[string]string{"ORIGIN": "x"})}, "request_headers.set"},
		"headers host":              {Rule{RequestHeaders: rh(map[string]string{"Host": "x"})}, "request_headers.set"},
		"headers ulvo":              {Rule{RequestHeaders: rh(map[string]string{"Ulvo-X": "x"})}, "request_headers.set"},
		"headers sec-websocket":     {Rule{RequestHeaders: rh(nil, "Sec-WebSocket-Key")}, "request_headers.remove"},
		"headers twice in set":      {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a", "user-agent": "b"})}, "request_headers.set"},
		"headers set and remove":    {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a"}, "user-agent")}, "request_headers.remove"},
		"headers remove twice":      {Rule{RequestHeaders: rh(nil, "Cookie", "COOKIE")}, "request_headers.remove"},
		"headers value empty":       {Rule{RequestHeaders: rh(map[string]string{"User-Agent": ""})}, "request_headers.set"},
		"headers value 1024":        {Rule{RequestHeaders: rh(map[string]string{"User-Agent": strings.Repeat("a", 1024)})}, ""},
		"headers value 1025":        {Rule{RequestHeaders: rh(map[string]string{"User-Agent": strings.Repeat("a", 1025)})}, "request_headers.set"},
		"headers value CR":          {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a\rb"})}, "request_headers.set"},
		"headers value LF":          {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a\nb"})}, "request_headers.set"},
		"headers value TAB":         {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a\tb"})}, "request_headers.set"},
		"headers value DEL":         {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "a\x7f"})}, "request_headers.set"},
		"headers value utf8":        {Rule{RequestHeaders: rh(map[string]string{"User-Agent": "é"})}, "request_headers.set"},
		"headers value data":        {Rule{RequestHeaders: rh(map[string]string{"User-Agent": `a; b # c " ' \ %[src] $host ${x}`})}, ""},
		"headers name CR":           {Rule{RequestHeaders: rh(nil, "Cookie\r")}, "request_headers.remove"},
		"timeout 3600":              {Rule{Timeout: 3600}, ""}, // the max_requests pairing is CheckLongTimeout's
		"timeout 301":               {Rule{Timeout: 301}, "timeout"},
		"timeout 7200":              {Rule{Timeout: 7200}, "timeout"},
	} {
		ps := tc.r.Check()
		if tc.field == "" && len(ps) > 0 {
			t.Errorf("%s: refused: %v", name, ps)
		}
		if tc.field != "" && !has(ps, tc.field) {
			t.Errorf("%s: want a problem on %s, got %v", name, tc.field, ps)
		}
	}
	// Every closed name is refused, in any case, in set and in remove.
	for _, n := range append(slices.Clone(ClosedRequestHeaders), "Ulvo-Route", "Sec-WebSocket-Key") {
		for _, v := range []string{n, strings.ToUpper(n)} {
			if ps := (Rule{RequestHeaders: rh(map[string]string{v: "x"})}).Check(); !has(ps, "request_headers.set") {
				t.Errorf("set %s accepted", v)
			}
			if ps := (Rule{RequestHeaders: rh(nil, v)}).Check(); !has(ps, "request_headers.remove") {
				t.Errorf("remove %s accepted", v)
			}
		}
	}
	// Timeouts: the five values.
	if !slices.Equal(Timeouts, []int{5, 15, 60, 300, 3600}) {
		t.Errorf("Timeouts = %v", Timeouts)
	}
}

func TestCheckFieldsRound15f2(t *testing.T) {
	rid := "r-0123456789abcdef"
	for name, tc := range map[string]struct {
		f     Fields
		field string
	}{
		"auth ok":            {Fields{Auth: "a-0123456789abcdef"}, ""},
		"auth bad":           {Fields{Auth: "a-0123456789ABCDEF"}, "auth"},
		"auth r-":            {Fields{Auth: rid}, "auth"},
		"rate ok":            {Fields{Rate: &RateLimit{ID: rid, Requests: 100000, PerSeconds: 60}}, ""},
		"rate 0":             {Fields{Rate: &RateLimit{ID: rid, Requests: 0, PerSeconds: 60}}, "rate"},
		"rate over":          {Fields{Rate: &RateLimit{ID: rid, Requests: 100001, PerSeconds: 1}}, "rate"},
		"rate per 2":         {Fields{Rate: &RateLimit{ID: rid, Requests: 1, PerSeconds: 2}}, "rate"},
		"rate id":            {Fields{Rate: &RateLimit{ID: "a-0123456789abcdef", Requests: 1, PerSeconds: 1}}, "rate"},
		"inflight ok":        {Fields{MaxRequests: &InFlight{ID: rid, Requests: 10000}}, ""},
		"inflight 10001":     {Fields{MaxRequests: &InFlight{ID: rid, Requests: 10001}}, "max_requests"},
		"inflight 0":         {Fields{MaxRequests: &InFlight{ID: rid, Requests: 0}}, "max_requests"},
		"inflight id":        {Fields{MaxRequests: &InFlight{ID: "x", Requests: 1}}, "max_requests"},
		"cookies ok":         {Fields{Cookies: &Cookies{Secure: true, SameSite: "none"}}, ""},
		"cookies none":       {Fields{Cookies: &Cookies{SameSite: "none"}}, "cookies.same_site"},
		"headers ok":         {Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", "x"}}, Remove: []string{"Cookie"}}}, ""},
		"headers lower":      {Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"cookie"}}}, "request_headers.remove"},
		"headers origin":     {Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"Origin"}}}, "request_headers.remove"},
		"headers set cookie": {Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"Cookie", "x"}}}}, "request_headers.set"},
		"headers CR value":   {Fields{RequestHeaders: &WireReqHeaders{Set: [][2]string{{"User-Agent", "x\r"}}}}, "request_headers.set"},
	} {
		ps := CheckFields(tc.f)
		if tc.field == "" && len(ps) > 0 {
			t.Errorf("%s: refused: %v", name, ps)
		}
		if tc.field != "" && !has(ps, tc.field) {
			t.Errorf("%s: want a problem on %s, got %v", name, tc.field, ps)
		}
	}
	// The wire's size counts the new fields.
	small := WireBytes(Fields{})
	if WireBytes(Fields{Auth: "a-0123456789abcdef", RequestHeaders: &WireReqHeaders{Remove: []string{"Cookie"}}}) <= small+30 {
		t.Error("WireBytes does not count the new fields")
	}
	// Fields round-trip with the wire's names.
	b, _ := json.Marshal(Fields{Auth: "a-1", Rate: &RateLimit{ID: "r-1", Requests: 2, PerSeconds: 60}, MaxRequests: &InFlight{ID: "r-1", Requests: 3}})
	if string(b) != `{"auth":"a-1","rate":{"id":"r-1","requests":2,"per_seconds":60},"max_requests":{"id":"r-1","requests":3}}` {
		t.Errorf("wire form: %s", b)
	}
	if b, _ := json.Marshal(Fields{}); string(b) != `{}` {
		t.Errorf("an empty Fields must stay {}: %s", b)
	}
}

func TestCheckLongTimeout(t *testing.T) {
	mr := func(n int) Fields { return Fields{MaxRequests: &InFlight{ID: "r-0123456789abcdef", Requests: n}} }
	for name, tc := range map[string]struct {
		f       Fields
		timeout int
		bad     bool
	}{
		"300 alone":      {Fields{}, 300, false},
		"0 alone":        {Fields{}, 0, false},
		"3600 alone":     {Fields{}, 3600, true},
		"3600 with 1":    {mr(1), 3600, false},
		"3600 with 100":  {mr(100), 3600, false},
		"3600 with 101":  {mr(101), 3600, true},
		"3600 with 0":    {mr(0), 3600, true},
		"3600 rate only": {Fields{Rate: &RateLimit{ID: "r-0123456789abcdef", Requests: 1, PerSeconds: 1}}, 3600, true},
		"300 with 5000":  {mr(5000), 300, false},
		"30 alone":       {Fields{}, 30, false}, // the core's own whole seconds: not a tier
		"301 alone":      {Fields{}, 301, true},
		"301 with 5":     {mr(5), 301, false},
		"1800 alone":     {Fields{}, 1800, true},
		"3599 alone":     {Fields{}, 3599, true},
		"3599 with 101":  {mr(101), 3599, true},
		"3601 with 5":    {mr(5), 3601, true}, // over the longest: refused whatever max_requests
		"86400 with 5":   {mr(5), 86400, true},
		"negative":       {mr(5), -1, true},
	} {
		if got := CheckLongTimeout(tc.f, tc.timeout); (len(got) > 0) != tc.bad || tc.bad && got[0].Field != "timeout" {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestGuardsHost(t *testing.T) {
	one := 1
	zero := 0
	rate := &RateLimit{ID: "r-0123456789abcdef", Requests: 1, PerSeconds: 1}
	inf := &InFlight{ID: "r-0123456789abcdef", Requests: 1}
	for name, tc := range map[string]struct {
		path string
		f    Fields
		r    Rule
		want bool
	}{
		"nothing":                 {"/x", Fields{}, Rule{}, false},
		"auth wire root":          {"", Fields{Auth: "a-0123456789abcdef"}, Rule{}, true},
		"auth wire slash":         {"/", Fields{Auth: "a-0123456789abcdef"}, Rule{}, true},
		"auth rule":               {"/", Fields{}, Rule{BasicAuth: &BasicAuth{Users: map[string]string{"a": "${secret.A}"}}}, true},
		"auth off":                {"/x", Fields{}, Rule{BasicAuth: &BasicAuth{Off: true}}, false},
		"rate on /login":          {"/login", Fields{Rate: rate}, Rule{}, true},
		"rate on root":            {"", Fields{Rate: rate}, Rule{}, false},
		"rate on slash":           {"/", Fields{Rate: rate}, Rule{}, false},
		"in flight on /api":       {"/api", Fields{MaxRequests: inf}, Rule{}, true},
		"in flight on root":       {"/", Fields{MaxRequests: inf}, Rule{}, false},
		"rule rate /login":        {"/login", Fields{}, Rule{Rate: "10/m"}, true},
		"rule rate off":           {"/login", Fields{}, Rule{Rate: "off"}, false},
		"rule rate on root":       {"/", Fields{}, Rule{Rate: "10/m"}, false},
		"rule max_requests":       {"/api", Fields{}, Rule{MaxRequests: &one}, true},
		"rule max_requests 0":     {"/api", Fields{}, Rule{MaxRequests: &zero}, false},
		"cookies never guard":     {"/api", Fields{Cookies: &Cookies{Secure: true}}, Rule{Cookies: &Cookies{Secure: true}}, false},
		"request_headers neither": {"/api", Fields{RequestHeaders: &WireReqHeaders{Remove: []string{"Cookie"}}}, Rule{RequestHeaders: &ReqHeaders{Remove: []string{"Cookie"}}}, false},
	} {
		if got := GuardsHost(tc.path, tc.f, tc.r); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestFeaturesAreTheClosedSet(t *testing.T) {
	want := []string{"exact", "rewrite", "answer", "response_headers", "address", "guard",
		"password", "rate", "max_requests", "cookies", "request_headers", "long_timeout", "weights", "edge", "lock", "console", "wake"}
	if !slices.Equal(Features, want) {
		t.Errorf("Features = %v", Features)
	}
}

func TestConstantsOfTheDesign(t *testing.T) {
	for name, c := range map[string][2]int{
		"MaxUsers": {MaxUsers, 16}, "MaxEnvAuthRecords": {MaxEnvAuthRecords, 32}, "MaxServerAuthRecords": {MaxServerAuthRecords, 256},
		"MaxAuthRecordBytes": {MaxAuthRecordBytes, 2200}, "MaxDecodedCred": {MaxDecodedCred, 512}, "MaxRateRequests": {MaxRateRequests, 100000},
		"MaxInFlight": {MaxInFlight, 10000}, "MaxLongInFlight": {MaxLongInFlight, 100}, "MaxEnvLongInFlight": {MaxEnvLongInFlight, 512},
		"MaxServerLongInFlight": {MaxServerLongInFlight, 1024}, "MaxReqHeaderValue": {MaxReqHeaderValue, 1024}, "AuthFailures": {AuthFailures, 10},
		"AuthFailures48": {AuthFailures48, 100}, "AuthWindowSeconds": {AuthWindowSeconds, 60}, "GuessAlarmPerMinute": {GuessAlarmPerMinute, 300},
		"ReloadsPerHour": {ReloadsPerHour, 6}, "MinPassword": {MinPassword, 16}, "MaxPassword": {MaxPassword, 256}, "StrongPassword": {StrongPassword, 24},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %d, the design says %d", name, c[0], c[1])
		}
	}
	if DefaultRealm != "Private" {
		t.Error(DefaultRealm)
	}
}
