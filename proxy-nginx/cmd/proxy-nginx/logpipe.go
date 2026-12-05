package main

import (
	"os"
	"syscall"

	"github.com/ulvoio/ulvo-plugins/internal/adapter"
)

// noBlockOnLog makes the write end of the proxy's log pipe non-blocking.
// O_NONBLOCK belongs to the open file description, which the child shares as
// its descriptors 1 and 2, so a full pipe (an adapter that does not read)
// makes the proxy's write fail with EAGAIN: a log line is lost, a worker does
// not block. It runs after cmd.Start: exec calls (*os.File).Fd, which puts the
// file back into blocking mode. The pipe is empty then, so nothing can block
// in between. The read end is not touched.
func noBlockOnLog(pw *os.File) error {
	rc, err := pw.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.SetNonblock(int(fd), true) }); err != nil {
		return err
	}
	return serr
}

// copyLog copies the proxy's log to the adapter's stderr (a variable so that
// a test can stand in for an adapter that has stopped reading).
var copyLog = adapter.FilterKeys
