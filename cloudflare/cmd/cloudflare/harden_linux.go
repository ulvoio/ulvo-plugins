package main

import "syscall"

const prSetDumpable, prGetDumpable = 4, 3

// hardenProcess runs before anything else: the process becomes non-dumpable
// (no ptrace attach and no /proc/PID/mem for another process of the same
// user, so cloudflared cannot read the API token from this memory) and has
// no core file. Every descriptor above 2 is made close-on-exec so that the
// child inherits none (no core.sock, no plugin.sock).
func hardenProcess() error {
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return e
	}
	closeInherited()
	return nil
}

func dumpable() (int, error) {
	r, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return -1, e
	}
	return int(r), nil
}
