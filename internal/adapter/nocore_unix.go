//go:build unix

package adapter

import "syscall"

// NoCoreDumps sets RLIMIT_CORE of this process to 0, soft and hard. The
// children it starts afterwards (the proxy) inherit it, so that a crash of the
// adapter or of the proxy's master or worker leaves no core file: the memory
// holds the password records' keys and hashes and the Authorization headers
// of the requests in flight. A process cannot raise a hard limit again, so
// nothing below can undo it. The error is returned for the caller to log; the
// plugin starts without the limit when it cannot be set (a container's own
// RLIMIT_CORE is the other guard).
func NoCoreDumps() error {
	return syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
}

// CoreLimit returns the soft and hard RLIMIT_CORE of this process (tests).
func CoreLimit() (cur, max uint64, err error) {
	var r syscall.Rlimit
	if err = syscall.Getrlimit(syscall.RLIMIT_CORE, &r); err != nil {
		return 0, 0, err
	}
	return uint64(r.Cur), uint64(r.Max), nil
}
