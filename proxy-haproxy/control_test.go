//go:build linux

package proxyhaproxy_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// The test build of the plugin (-tags podostest) reads files of its plugin
// directory; control writes them. Stderr of the plugin and of HAProxy is kept
// per directory.

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

var (
	errMu sync.Mutex
	errs  = map[string]*syncBuf{}
)

func stderrFor(dir string) io.Writer {
	errMu.Lock()
	defer errMu.Unlock()
	b := &syncBuf{}
	errs[dir] = b
	return io.MultiWriter(os.Stderr, b)
}

type control struct{ dir string }

func (c control) flag(name string, on bool, text string) {
	p := filepath.Join(c.dir, name)
	if on {
		_ = os.WriteFile(p, []byte(text), 0o600)
	} else {
		_ = os.Remove(p)
	}
}

func (c control) FailNextAuthWrite()   { c.flag("test-auth-write-fail", true, "") }
func (c control) LoseCounters(on bool) { c.flag("test-lose-counters", on, "") }
func (c control) ThrowInScripts(on bool, text string) {
	c.flag("test-throw", on, text)
}

func (c control) Stderr() string {
	errMu.Lock()
	b := errs[c.dir]
	errMu.Unlock()
	if b == nil {
		return ""
	}
	return b.String()
}

var _ sdktest.ProxyTestControl = control{}
