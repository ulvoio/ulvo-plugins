//go:build unix

package adapter

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A child started after NoCoreDumps has RLIMIT_CORE 0, soft and hard (the
// proxy's master and workers inherit it). The limit is set in a helper process
// so that the test binary keeps its own.
func TestNoCoreDumpsIsInheritedByChildren(t *testing.T) {
	if os.Getenv("PODOS_NOCORE_HELPER") == "1" {
		if err := NoCoreDumps(); err != nil {
			t.Fatal(err)
		}
		cur, max, err := CoreLimit()
		if err != nil || cur != 0 || max != 0 {
			t.Fatalf("core limit %d %d %v", cur, max, err)
		}
		out, err := exec.Command("sh", "-c", "ulimit -Sc; ulimit -Hc").Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Fields(string(out)); len(got) != 2 || got[0] != "0" || got[1] != "0" {
			t.Fatalf("the child's core limits are %q, want 0 and 0", got)
		}
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoCoreDumpsIsInheritedByChildren$")
	cmd.Env = append(os.Environ(), "PODOS_NOCORE_HELPER=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
