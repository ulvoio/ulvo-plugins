//go:build !unix

package adapter

// NoCoreDumps does nothing where there is no RLIMIT_CORE.
func NoCoreDumps() error { return nil }

// CoreLimit has no value where there is no RLIMIT_CORE.
func CoreLimit() (cur, max uint64, err error) { return 0, 0, nil }
