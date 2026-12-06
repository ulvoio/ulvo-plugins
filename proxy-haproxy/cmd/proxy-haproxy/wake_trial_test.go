//go:build linux

package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// Round 11b trial (not a product test: it only runs with ULVO_TRIAL=1 and prints
// numbers): HAProxy's memory, the script's memory and the CPU with 512 held.
var rigLuaExtra = `
core.register_cli({ "ulvo", "mem" }, "ulvo mem", function(applet)
  local a = collectgarbage("count")
  collectgarbage("collect")
  applet:send(string.format("lua_kib=%.0f after_collect_kib=%.0f\n", a, collectgarbage("count")))
end)
`

func (g *wakeRig) cpuTicks() int {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", g.pid))
	f := strings.Fields(string(b[strings.LastIndex(string(b), ")")+2:]))
	var u, s int
	fmt.Sscan(f[11], &u)
	fmt.Sscan(f[12], &s)
	return u + s
}

func TestWakeTrialMemory(t *testing.T) {
	if os.Getenv("ULVO_TRIAL") == "" {
		t.Skip("trial")
	}
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 60, "w2": 60}, true)
	release := make(chan struct{})
	startFakeHub(t, g.dir, func(id string, r *http.Request) (int, map[string]string) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return 200, nil
	})
	t.Logf("help: %s", strings.ReplaceAll(g.cli("help"), "\n", "|"))
	time.Sleep(500 * time.Millisecond)
	t.Logf("idle:      PSS %d KiB, %s", g.pss(), strings.TrimSpace(g.cli("ulvo mem")))
	var wg sync.WaitGroup
	for i := 0; i < 512; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); g.get([]string{"w1", "w2"}[i%2]) }()
	}
	waitFor(t, "512 held", 300, func() bool { return g.held("w1")+g.held("w2") == 512 })
	time.Sleep(time.Second)
	t.Logf("held 512:  PSS %d KiB, %s", g.pss(), strings.TrimSpace(g.cli("ulvo mem")))
	c0, w0 := g.cpuTicks(), time.Now()
	time.Sleep(4 * time.Second)
	t.Logf("CPU while held: %.2f%% of one CPU (4 s)", float64(g.cpuTicks()-c0)/100/time.Since(w0).Seconds()*100)
	if a := g.get("g", "X-Ac: 1;7F000000/8;\r\n"); a.status != 200 {
		t.Errorf("ruled route while 512 held: %+v", a)
	}
	if a := g.get("g", "X-Ac: 1;0A000000/8;\r\n"); a.status != 403 {
		t.Errorf("refused route while 512 held: %+v", a)
	}
	close(release)
	wg.Wait()
	t.Logf("after:     PSS %d KiB, %s", g.pss(), strings.TrimSpace(g.cli("ulvo mem")))
	time.Sleep(3 * time.Second)
	t.Logf("after 3 s: PSS %d KiB", g.pss())
	for _, c := range []string{"show pools", "show activity"} {
		t.Logf("%s: %.600s", c, strings.ReplaceAll(g.cli(c), "\n", "|"))
	}
	// the yardstick: 512 requests held by a slow SERVER (no Lua, no hub): what
	// 512 open streams cost HAProxy by themselves
	g2 := startWakeRig(t, luaMaxMemMiB, map[string]int{}, false)
	b2 := g2.pss()
	var wg2 sync.WaitGroup
	for i := 0; i < 512; i++ {
		wg2.Add(1)
		go func() { defer wg2.Done(); g2.get("plain", "X-Slow: 1\r\n") }()
	}
	time.Sleep(2 * time.Second)
	t.Logf("yardstick: 512 held by the server: PSS before %d, during %d KiB", b2, g2.pss())
	wg2.Wait()
}

// Does `timeout client` end a held action before a long wake? The rig's
// timeout client is 2 s; the hub answers after 6 s. Prints what each kind of
// visitor sees (ULVO_TRIAL=1; a measurement, not a product test).
func TestWakeTrialClientTimeout(t *testing.T) {
	if os.Getenv("ULVO_TRIAL") == "" {
		t.Skip("trial")
	}
	rigClientTimeout = "2s"
	defer func() { rigClientTimeout = "10s" }()
	g := startWakeRig(t, luaMaxMemMiB, map[string]int{"w1": 30}, false)
	startFakeHub(t, g.dir, hubOK(6*time.Second))
	start := time.Now()
	c := g.holdRaw("w1")
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(12 * time.Second))
	b := make([]byte, 512)
	n, err := c.Read(b)
	t.Logf("visitor after %v: %d bytes %q, err %v; held count %d", time.Since(start).Round(100*time.Millisecond), n, b[:n], err, g.held("w1"))
	time.Sleep(5 * time.Second)
	t.Logf("held count 5 s later: %d; log: %.300q", g.held("w1"), g.stderr.String())
}
