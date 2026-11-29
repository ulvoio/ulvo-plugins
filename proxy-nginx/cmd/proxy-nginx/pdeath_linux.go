package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// A parent that dies hard takes nginx down gracefully with it. The signal is
// tied to the thread that starts the child: the supervisor locks its thread.
func setPdeathsig(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGQUIT}
}

// checkPlainTCP refuses a socket nginx cannot inherit: Go makes listeners
// MPTCP sockets by default, and nginx opens its own socket for the address
// instead (two listeners, the visitor's connections never accepted).
func checkPlainTCP(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	proto := -1
	if err := rc.Control(func(fd uintptr) {
		proto, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, 38) // SO_PROTOCOL
	}); err != nil {
		return err
	}
	if proto == 262 { // IPPROTO_MPTCP
		return errors.New("a listener is an MPTCP socket: the core must create the public listeners with SetMultipathTCP(false)")
	}
	return nil
}
