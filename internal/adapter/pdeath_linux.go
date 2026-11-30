package adapter

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// SetPdeathsig makes sig reach the child when this process dies (a hard death
// stops the proxy gracefully, with the proxy's own quit signal). The signal is
// tied to the thread that starts the child: the supervisor locks its thread.
func SetPdeathsig(c *exec.Cmd, sig syscall.Signal) {
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: sig}
}

// CheckPlainTCP refuses a socket nginx cannot inherit: Go makes listeners
// MPTCP sockets by default, and nginx opens its own socket for the address
// instead (two listeners, the visitor's connections never accepted).
func CheckPlainTCP(f *os.File) error {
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
