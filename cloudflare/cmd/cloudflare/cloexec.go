package main

import "syscall"

// closeInherited marks every open descriptor above 2 close-on-exec. Go's own
// descriptors already are; this covers one a parent handed down, so that
// cloudflared inherits nothing.
func closeInherited() {
	for fd := 3; fd < 256; fd++ {
		if _, err := fcntlGetFD(fd); err == nil {
			syscall.CloseOnExec(fd)
		}
	}
}

func fcntlGetFD(fd int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}
