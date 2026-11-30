//go:build !linux

package adapter

import (
	"os"
	"os/exec"
	"sync"
	"syscall"
)

// SetPdeathsig does nothing outside Linux.
func SetPdeathsig(*exec.Cmd, syscall.Signal) {}

// CheckPlainTCP accepts every socket outside Linux.
func CheckPlainTCP(*os.File) error { return nil }

// StartReaper does nothing outside Linux.
func StartReaper(sync.Locker, func() int) {}
