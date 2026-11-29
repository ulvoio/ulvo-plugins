//go:build !linux

package main

import (
	"os"
	"os/exec"
)

func setPdeathsig(*exec.Cmd) {}

func checkPlainTCP(*os.File) error { return nil }

func startReaper(*nginx) {}
