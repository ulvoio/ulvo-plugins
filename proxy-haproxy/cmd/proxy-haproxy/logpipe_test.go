package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// After the start helper, a full log pipe makes a write fail with EAGAIN
// instead of blocking: the flag also stays on a pipe given to exec.
func TestLogPipeWriteEndDoesNotBlock(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close()
	cmd := exec.Command("sleep", "5")
	cmd.Stdout, cmd.Stderr = pw, pw // exec calls Fd(): the file is blocking again
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if err := noBlockOnLog(pw); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	go func() {
		rc, _ := pw.SyscallConn()
		var werr error
		_ = rc.Control(func(fd uintptr) {
			buf := make([]byte, 4096)
			for range 1 << 12 { // 16 MB: far past the pipe's capacity
				if _, werr = syscall.Write(int(fd), buf); werr != nil {
					return
				}
			}
		})
		res <- werr
	}()
	select {
	case e := <-res:
		if !errors.Is(e, syscall.EAGAIN) {
			t.Fatalf("a write to a full pipe returned %v, want EAGAIN", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a write to a full pipe blocks")
	}
}
