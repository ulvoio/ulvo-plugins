package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func frontendsText(t *testing.T) string {
	t.Helper()
	return mustParse(t, testTable()).text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true).cfg()
}

// Round 15e: the log is 8192 bytes long, the user agent and the referer are
// captured with their bounds BEFORE every http-request rule (slots 0 and 1),
// the path is the third slot, and the bounds of host and method are in the rules.
func TestAccessLogConfiguration(t *testing.T) {
	cfg := frontendsText(t)
	for _, fe := range []string{"frontend fe_http", "frontend fe_https"} {
		i := strings.Index(cfg, fe)
		part := cfg[i:]
		if j := strings.Index(part[1:], "\nfrontend "); j >= 0 {
			part = part[:j+1]
		}
		if j := strings.Index(part, "\nbackend "); j >= 0 {
			part = part[:j]
		}
		for _, want := range []string{
			"len 8192 format raw local0",
			"capture request header User-Agent len 256",
			"capture request header Referer len 128",
			"http-request capture path len 512",
			// a refused connection is 502 as under nginx; "no server" stays 503
			`http-after-response set-status 502 reason "Bad Gateway" if { status 503 } { txn.sess_term_state -m str SC } { srv_id -m found }`,
			// not `{ method,length le 32 }`: HAProxy warns about that form at every load
			"http-request set-var(txn.mlen) method,length",
			"http-request set-var(txn.method) method,upper if { var(txn.mlen) -m int le 32 }",
			"http-request set-var(txn.host) req.hdr(host),field(1,:),lower if { req.hdr(host),field(1,:),length le 253 }",
		} {
			if !strings.Contains(part, want) {
				t.Errorf("%s lacks %q", fe, want)
			}
		}
		// slot order: both header captures, then the rules, then the path capture
		ua, rf := strings.Index(part, "capture request header User-Agent"), strings.Index(part, "capture request header Referer")
		firstRule, pathCap := strings.Index(part, "http-request"), strings.Index(part, "http-request capture path")
		if !(ua < rf && rf < firstRule && firstRule < pathCap) {
			t.Errorf("%s: capture order wrong (ua %d, referer %d, first rule %d, path %d)", fe, ua, rf, firstRule, pathCap)
		}
		// the path is the fetch `path` (without the query), never pathq or url
		if strings.Contains(part, "capture pathq") || strings.Contains(part, "capture url") || strings.Contains(part, "capture capture.req") {
			t.Errorf("%s: the path capture must be `path`", fe)
		}
	}
	if sdk.LogLineBytes != 8192 || sdk.MaxPathBytes != 512 || sdk.MaxUserAgentBytes != 256 || sdk.MaxHostBytes != 253 {
		t.Error("the SDK bounds changed: the worst-case arithmetic in logFormat must be redone")
	}
	if capSlotUA != 0 || capSlotReferer != 1 || capSlotPath != 2 {
		t.Error("capture slots changed: the log format reads 0, 1 and 2")
	}
	if !strings.Contains(logFormat, `capture.req.hdr(2),json(utf8s)`) || !strings.Contains(logFormat, `"ua":"%[capture.req.hdr(0),json(utf8s)]"`) ||
		!strings.Contains(logFormat, `"rf":"%[capture.req.hdr(1),json(utf8s)]"`) || !strings.Contains(logFormat, `"u":%Tr.0e-3`) {
		t.Errorf("the log format does not read the slots it declares: %s", logFormat)
	}
}

// S9: no header but User-Agent and Referer is in any log format or capture.
func TestOnlyUserAgentAndRefererAreLogged(t *testing.T) {
	cfg := frontendsText(t)
	capture := regexp.MustCompile(`(?m)^\s*capture (request|response|cookie) (header )?(\S+)`)
	for _, m := range capture.FindAllStringSubmatch(cfg, -1) {
		if m[1] != "request" || !strings.EqualFold(m[3], "User-Agent") && !strings.EqualFold(m[3], "Referer") {
			t.Errorf("unexpected capture %q", m[0])
		}
	}
	var formats []string
	for _, ln := range strings.Split(cfg, "\n") {
		if s := strings.TrimSpace(ln); strings.HasPrefix(s, "log-format") || strings.HasPrefix(s, "capture ") || strings.HasPrefix(s, "error-log-format") || strings.HasPrefix(s, "http-request capture") {
			formats = append(formats, strings.ToLower(s))
		}
	}
	formats = append(formats, strings.ToLower(logFormat))
	all := strings.Join(formats, "\n")
	for _, bad := range []string{"authorization", "cookie", "x-forwarded-for", "set-cookie", "proxy-authorization", "x-real-ip", "forwarded"} {
		if strings.Contains(all, bad) {
			t.Errorf("a log format or capture names %q", bad)
		}
	}
	// no header fetch in the format but the capture slots; no %hr, %hrl, %hs, %[req.hdr
	for _, bad := range []string{"%hr", "%hs", "%[req.hdr", "%[res.hdr", "%r\"", "%hu", "%hu", "%[url", "%ci", "%cp", "%HU", "%HQ", "%HP", "%[query", "%[pathq"} {
		if strings.Contains(logFormat, bad) {
			t.Errorf("the log format holds %q", bad)
		}
	}
}

// Nothing per request goes to HAProxy's own output: the only `log` target is
// the datagram socket of the adapter, there is no error log format, no
// health-check log and no log forwarder.
func TestNoLogToStderr(t *testing.T) {
	cfg := frontendsText(t)
	for _, ln := range strings.Split(cfg, "\n") {
		s := strings.TrimSpace(ln)
		if strings.HasPrefix(s, "log ") && !strings.HasPrefix(s, "log /run/p/log.sock len 8192 format raw local0") {
			t.Errorf("a log target other than the adapter socket: %q", s)
		}
	}
	for _, bad := range []string{"stderr", "stdout", "log-stderr", "log-forward", "error-log-format", "log-health-checks", "log-error-via-logformat", "log global", "log-profile", "debug", "quiet"} {
		if strings.Contains(cfg, bad) {
			t.Errorf("configuration holds %q", bad)
		}
	}
}

// The worst-case line of S24: every bounded text field at its bound, every byte
// escaped six-fold, every number at its widest. The line must stay inside the
// 8192 bytes of `log ... len`, and it must be valid JSON.
func TestWorstCaseLineFits(t *testing.T) {
	esc := func(n int) string { return strings.Repeat(`\u0001`, n) } // a control byte: six
	num := func(n int) string { return strings.Repeat("9", n) }
	worst := strings.NewReplacer(
		"%[var(txn.id),json]", strings.Repeat("a", 64), "%ST", "-1", "%Ta", num(12), "%U", num(19), "%B", num(19), "%ts", "sH",
		"%[var(txn.z),json]", "1", "%si:%sp", "[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:65535", "%Ts.%ms", num(10)+"."+num(3),
		"%[var(txn.method),json]", esc(maxLoggedMethod), "%[var(txn.host),json]", esc(sdk.MaxHostBytes),
		"%[capture.req.hdr(2),json(utf8s)]", esc(sdk.MaxPathBytes), "%[var(txn.client),json]", strings.Repeat("f", 45),
		"%[var(txn.rid),json]", strings.Repeat("f", 36), "%Tr", num(12),
		"%[capture.req.hdr(0),json(utf8s)]", esc(sdk.MaxUserAgentBytes), "%[capture.req.hdr(1),json(utf8s)]", esc(maxLoggedReferer),
	).Replace(logFormat)
	if strings.Contains(worst, "%") {
		t.Fatalf("a placeholder was not replaced: %s", worst[:200])
	}
	if len(worst) > sdk.LogLineBytes {
		t.Fatalf("the worst-case line is %d bytes, over %d", len(worst), sdk.LogLineBytes)
	}
	if len(worst) > 7800 {
		t.Errorf("the worst-case line is %d bytes: the comment of logFormat says under 7,800", len(worst))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(worst), &m); err != nil {
		t.Fatalf("the worst-case line is not JSON: %v", err)
	}
	t.Logf("worst-case line: %d of %d bytes", len(worst), sdk.LogLineBytes)
}

// A whole line with the three new keys is JSON, and u -1 is a negative number.
func TestNewKeysAreJSON(t *testing.T) {
	for _, c := range []struct {
		u    string
		want float64
	}{{"12", 0.012}, {"-1", -0.001}, {"0", 0}} {
		line := strings.ReplaceAll(realLine("200", "----", "10.0.0.2:80"), "12.0e-3", c.u+".0e-3")
		var l struct {
			U  float64 `json:"u"`
			UA string  `json:"ua"`
			RF string  `json:"rf"`
			P  string  `json:"p"`
		}
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatalf("not JSON: %v: %s", err, line)
		}
		if l.U < c.want-1e-9 || l.U > c.want+1e-9 || l.UA != "curl" || l.RF != "https://a.example" || l.P != "/x" {
			t.Errorf("u %q: got %+v", c.u, l)
		}
	}
}

func TestReasonOf(t *testing.T) {
	for _, c := range []struct {
		status  int
		flags   string
		backend string
		want    string
	}{
		{499, "CH--", "10.0.0.2:80", sdk.ReasonClientClosed},
		{499, "CR--", "", sdk.ReasonClientClosed},
		{499, "--", "10.0.0.2:80", ""}, // a 499 of the application: no C flag
		{499, "", "", ""},
		{503, "SC--", "", sdk.ReasonNoBackend},
		{503, "SC--", "-:-", sdk.ReasonNoBackend},
		{503, "SC--", "-", sdk.ReasonNoBackend},
		{503, "sQ--", "", sdk.ReasonNoBackend},
		{503, "SC--", "10.0.0.2:80", sdk.ReasonConnectRefused},
		{502, "SC", "10.0.0.2:80", sdk.ReasonConnectRefused},
		{504, "sH--", "10.0.0.2:80", sdk.ReasonResponseTimeout},
		{502, "SH--", "10.0.0.2:80", sdk.ReasonBackendClosed},
		{502, "SD--", "10.0.0.2:80", sdk.ReasonBackendClosed},
		{502, "PH--", "10.0.0.2:80", sdk.ReasonBackendClosed}, // an invalid answer: nginx says backend_closed
		{200, "PH--", "10.0.0.2:80", ""},
		{413, "PR--", "", sdk.ReasonBodyTooLarge},
		{413, "LR--", "", sdk.ReasonBodyTooLarge},
		// no reason: no conformance case stands behind these
		{503, "sC--", "10.0.0.2:80", ""},
		{200, "SD--", "10.0.0.2:80", ""},
		{301, "SD--", "10.0.0.2:80", ""},
		{400, "PR--", "", ""},
		{414, "PR--", "", ""},
		{421, "LR--", "", ""},
		{200, "----", "10.0.0.2:80", ""},
		{404, "----", "10.0.0.2:80", ""},
		{413, "----", "10.0.0.2:80", ""}, // the application's own 413
		{400, "----", "10.0.0.2:80", ""}, // the application's own 400
		{502, "----", "10.0.0.2:80", ""},
		{503, "----", "10.0.0.2:80", ""}, // the application's own 503
		{408, "cR--", "", ""},
		{500, "PR--", "", ""},
		{200, "CD--", "10.0.0.2:80", ""}, // the visitor left during the data: the answer was sent
		{400, "CD--", "10.0.0.2:80", ""},
		{0, "", "", ""},
		{503, "S", "10.0.0.2:80", ""},
	} {
		got := reasonOf(c.status, c.flags, c.backend)
		if got != c.want {
			t.Errorf("reasonOf(%d, %q, %q) = %q, want %q", c.status, c.flags, c.backend, got, c.want)
		}
		if got != "" && !isKnownReason(got) {
			t.Errorf("%q is not in sdk.Reasons", got)
		}
	}
}

func isKnownReason(r string) bool {
	for _, k := range sdk.Reasons {
		if k == r {
			return true
		}
	}
	return false
}
