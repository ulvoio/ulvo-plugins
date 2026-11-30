package adapter

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestReapZombies(t *testing.T) {
	kept := exec.Command("true")
	gone := exec.Command("true")
	for _, c := range []*exec.Cmd{kept, gone} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	state := func(pid int) byte { s, _ := procState(pid); return s }
	for i := 0; i < 200 && (state(kept.Process.Pid) != 'Z' || state(gone.Process.Pid) != 'Z'); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if _, ppid := procState(gone.Process.Pid); ppid != os.Getpid() {
		t.Fatalf("parent of the child is %d", ppid)
	}
	// Both are zombies; the one named as kept must stay for its own Wait.
	reapZombies(kept.Process.Pid)
	if s := state(gone.Process.Pid); s != 0 {
		t.Errorf("the other zombie is still there (state %q)", s)
	}
	if s := state(kept.Process.Pid); s != 'Z' {
		t.Errorf("the kept child was reaped (state %q)", s)
	}
	if err := kept.Wait(); err != nil {
		t.Errorf("Wait of the kept child: %v", err)
	}
	_ = gone.Wait() // already reaped: an error is fine
}
