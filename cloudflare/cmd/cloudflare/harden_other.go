//go:build !linux

package main

// hardenProcess: the plugin only runs on Linux; elsewhere (the developer's
// machine, the tests) only the descriptors are made close-on-exec.
func hardenProcess() error {
	closeInherited()
	return nil
}
