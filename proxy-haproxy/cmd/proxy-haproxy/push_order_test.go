package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-1, fix round, M4: the commits of the maps. A fake runtime socket
// applies `prepare/add/commit map` to its own state and checks, after every
// commit, that no route can be selected without its records: for every ID
// that a routing map names, every per-id map that the old or the new table
// has a line for holds a line for it. The real proxy under load is tested in
// proxy-haproxy/changes_test.go.

type mapRuntime struct {
	mu      sync.Mutex
	state   map[string]map[string]string // map name to key to value
	pending map[string][]string          // "path" to the lines added to the open version
	commits []string
	check   func(commit string, state map[string]map[string]string)
	l       layout
}

func newMapRuntime(t *testing.T, l layout, have map[string]string) (*mapRuntime, rtClient) {
	t.Helper()
	f := &mapRuntime{state: map[string]map[string]string{}, pending: map[string][]string{}, l: l}
	for _, n := range mapNames {
		f.state[n] = parseLines(have[n])
	}
	dir, err := os.MkdirTemp("", "hap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, _ := readUntilBlank(c)
			_, _ = c.Write([]byte(f.answer(b)))
			c.Close()
		}
	}()
	return f, rtClient{sock: sock}
}

// readUntilBlank reads "cmd\n" or "cmd <<\nlines\n\n".
func readUntilBlank(c net.Conn) (string, error) {
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		sb.Write(buf[:n])
		s := sb.String()
		if !strings.Contains(s, " <<\n") && strings.HasSuffix(s, "\n") {
			return s, nil
		}
		if strings.HasSuffix(s, "\n\n") {
			return s, nil
		}
		if err != nil {
			return s, err
		}
	}
}

func parseLines(s string) map[string]string {
	out := map[string]string{}
	for _, ln := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if ln == "" {
			continue
		}
		k, v, _ := strings.Cut(ln, " ")
		out[k] = v
	}
	return out
}

func (f *mapRuntime) nameOf(path string) string {
	return strings.TrimSuffix(strings.TrimPrefix(path, f.l.Root+"/m/"), ".map")
}

func (f *mapRuntime) answer(msg string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	head, payload, _ := strings.Cut(msg, " <<\n")
	w := strings.Fields(strings.TrimSpace(head))
	switch {
	case len(w) == 3 && w[0] == "prepare" && w[1] == "map":
		f.pending[w[2]] = nil
		return "New version created: 1\n"
	case len(w) == 4 && w[0] == "add" && w[1] == "map":
		for _, ln := range strings.Split(strings.TrimSpace(payload), "\n") {
			if ln != "" {
				f.pending[w[3]] = append(f.pending[w[3]], ln)
			}
		}
		return "\n"
	case len(w) == 4 && w[0] == "commit" && w[1] == "map":
		n := f.nameOf(w[3])
		f.state[n] = parseLines(strings.Join(f.pending[w[3]], "\n"))
		f.commits = append(f.commits, n)
		if f.check != nil {
			f.check(n, f.state)
		}
		return "\n"
	}
	return "unknown command\n"
}

func routeTable(routes ...sdk.ProxyRoute) sdk.ProxyTable {
	t := testTable()
	t.Hosts = []sdk.ProxyHost{{Host: "app.example.com", TLS: "off", Guarded: true}}
	t.Routes = routes
	return t
}

func deniedRoute(id, path string, exact bool) sdk.ProxyRoute {
	return sdk.ProxyRoute{ID: id, Host: "app.example.com", Path: path, Exact: exact,
		Backends: []sdk.ProxyBackend{{Addr: "10.88.0.4:8080"}}, Deny: []string{"10.0.0.0/8"}}
}

func TestMapCommitsKeepEveryRouteWithItsRecords(t *testing.T) {
	l := layout{Dir: "/run/p", Root: "/run/p/cfg"}
	root := sdk.ProxyRoute{ID: "root", Host: "app.example.com", Path: "/", Backends: []sdk.ProxyBackend{{Addr: "10.88.0.3:8080"}}}
	for _, c := range []struct {
		name     string
		old, new []sdk.ProxyRoute
		commits  []string // the exact order, when the change has one
	}{
		{"a sub-rule leaves", []sdk.ProxyRoute{root, deniedRoute("adm", "/admin", false), deniedRoute("sub", "/admin/sub", false)},
			[]sdk.ProxyRoute{root, deniedRoute("adm", "/admin", false)}, []string{"route80", "body", "timeout", "sec", "addr"}},
		{"prefix to exact", []sdk.ProxyRoute{root, deniedRoute("adm-p", "/admin", false)},
			[]sdk.ProxyRoute{root, deniedRoute("adm-e", "/admin", true)}, nil},
		{"exact to prefix", []sdk.ProxyRoute{root, deniedRoute("adm-e", "/admin", true)},
			[]sdk.ProxyRoute{root, deniedRoute("adm-p", "/admin", false)}, nil},
		{"a rule is added", []sdk.ProxyRoute{root},
			[]sdk.ProxyRoute{root, deniedRoute("adm", "/admin", false)}, nil},
		{"the rule moves to another ID", []sdk.ProxyRoute{root, deniedRoute("adm-1", "/admin", false)},
			[]sdk.ProxyRoute{root, deniedRoute("adm-2", "/admin", false)}, nil},
		{"everything leaves", []sdk.ProxyRoute{root, deniedRoute("adm", "/admin", false)}, []sdk.ProxyRoute{}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			have, want := parseSplit(t, routeTable(c.old...)).maps(), parseSplit(t, routeTable(c.new...)).maps()
			f, rc := newMapRuntime(t, l, have)
			p := &proxy{rc: rc, l: l}
			perID := map[string]bool{}
			for _, n := range perIDMaps {
				perID[n] = true
			}
			f.check = func(commit string, st map[string]map[string]string) {
				for _, rn := range []string{"route80", "exact80", "route443", "exact443", "acme"} {
					for _, id := range st[rn] {
						for _, n := range perIDMaps {
							if _, was := parseLines(have[n])[id]; !was {
								if _, will := parseLines(want[n])[id]; !will {
									continue
								}
							}
							if _, ok := st[n][id]; !ok {
								t.Errorf("after the commit of %s: %s names route %s, which has a line in %s of its table but none in the loaded %s", commit, rn, id, n, n)
							}
						}
					}
				}
			}
			if err := p.pushMaps(have, want); err != nil {
				t.Fatal(err)
			}
			// the loaded maps are the wanted ones, as sets of lines
			for _, n := range mapNames {
				got, wantLines := f.state[n], parseLines(want[n])
				if fmt.Sprint(got) != fmt.Sprint(wantLines) {
					t.Errorf("map %s ends as %v, want %v", n, got, wantLines)
				}
			}
			// every per-id commit of the first step comes before every routing
			// commit, and the final per-id commits come after them
			lastRouting, firstRouting := -1, -1
			for i, n := range f.commits {
				if !perID[n] {
					lastRouting = i
					if firstRouting < 0 {
						firstRouting = i
					}
				}
			}
			for i, n := range f.commits {
				if perID[n] && i > firstRouting && i < lastRouting {
					t.Errorf("commits %v: a per-id map (%s) between routing maps", f.commits, n)
				}
			}
			if c.commits != nil && !slices.Equal(f.commits, c.commits) {
				t.Errorf("commits %v, want %v", f.commits, c.commits)
			}
			t.Logf("commits: %v", f.commits)
		})
	}
}

func TestUnionMap(t *testing.T) {
	for _, c := range []struct{ name, old, new, want string }{
		{"route80", "a r1\nb r2\n", "a r1\n", "a r1\nb r2\n"},
		{"route80", "a r1\n", "a r1\nb r2\n", "a r1\nb r2\n"},
		{"route80", "a r1\n", "a r9\nb r2\n", "a r9\nb r2\n"},
		{"route80", "", "a r1\n", "a r1\n"},
		{"route80", "a r1\n", "", "a r1\n"},
		{"hosts", "h x\ng xg\n", "h xe\n", "h xe\ng xg\n"},
		{"hosts", "h xg\n", "h xr\n", "h xrg\n"},
		{"hosts", "h xg\n", "h xr\nk xh\n", "h xrg\nk xh\n"},
	} {
		if got := unionMap(c.name, c.old, c.new); got != c.want {
			t.Errorf("unionMap(%s, %q, %q) = %q, want %q", c.name, c.old, c.new, got, c.want)
		}
	}
	if !sameLines("a 1\nb 2\n", "b 2\na 1\n") || sameLines("a 1\n", "a 2\n") || sameLines("a 1\n", "a 1\nb 2\n") {
		t.Error("sameLines")
	}
}
