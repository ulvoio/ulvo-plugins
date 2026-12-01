package main

import (
	"strings"
	"testing"
	"time"
)

// No set-dumpable (a core dump would hold the keys), and no secret-bearing
// sample in the log format or the access lines.
func TestConfigHasNoDumpableNorAuthorizationInTheLog(t *testing.T) {
	m := mustParse(t, testTable())
	f := m.text(layout{Dir: "/run/p", Root: "/run/p/cfg"}, testListeners(), true)
	cfg := f.cfg()
	if strings.Contains(cfg, "set-dumpable") {
		t.Error("the configuration has set-dumpable")
	}
	for _, line := range strings.Split(cfg, "\n") {
		if strings.Contains(line, "log-format") && (strings.Contains(strings.ToLower(line), "authorization") || strings.Contains(line, "%[req.hdr") || strings.Contains(line, "%[req.fhdr") || strings.Contains(line, "%hr")) {
			t.Errorf("a log format reads a request header: %s", line)
		}
	}
	for _, line := range strings.Split(cfg, "\n") {
		if strings.Contains(line, "capture request header") && !strings.Contains(line, "User-Agent") && !strings.Contains(line, "Referer") {
			t.Errorf("a header is captured into the log: %s", line)
		}
	}
}

func TestReloadLogCountsTheLastHour(t *testing.T) {
	var l reloadLog
	now := time.Now()
	l.note(now.Add(-2 * time.Hour))
	l.note(now.Add(-30 * time.Minute))
	l.note(now.Add(-time.Minute))
	if n := l.lastHour(now); n != 2 {
		t.Errorf("reloads in the last hour: %d, want 2", n)
	}
	if n := l.lastHour(now.Add(45 * time.Minute)); n != 1 {
		t.Errorf("an hour later: %d, want 1", n)
	}
}

func TestParseLuaStats(t *testing.T) {
	s, err := parseLuaStats("fail=3 cookie_lines_removed=4 cookie_filter_failed=5\n")
	if err != nil || s != (luaStats{3, 4, 5}) {
		t.Errorf("got %+v, %v", s, err)
	}
	for _, bad := range []string{"", "fail=1", "fail=x cookie_lines_removed=1 cookie_filter_failed=1", "fail=-1 cookie_lines_removed=1 cookie_filter_failed=1"} {
		if _, err := parseLuaStats(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

func TestTableUse(t *testing.T) {
	n, size, used := tableUse("# table: st_busy, type: string, size:4096, used:12")
	if n != "st_busy" || size != 4096 || used != 12 {
		t.Errorf("got %q %d %d", n, size, used)
	}
}
