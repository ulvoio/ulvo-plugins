//go:build linux

package sdk

import (
	"errors"
	"net"
	"syscall"
)

// peerOutside is the check of the hook server's peer. It reads SO_PEERCRED.
// The kernel translates the peer's pid into the pid namespace of the process that calls getsockopt (us): a peer outside it
// (the core, in the host's namespace) has no pid there and reads as 0; a peer
// inside it, or in a namespace below it, has its pid.
var peerOutside = func(c net.Conn) (bool, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false, errors.New("not a unix connection")
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return false, err
	}
	var cred *syscall.Ucred
	var serr error
	if err := rc.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return false, err
	}
	if serr != nil {
		return false, serr
	}
	return cred.Pid == 0, nil
}
