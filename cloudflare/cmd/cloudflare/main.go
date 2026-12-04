// Command cloudflare is the adapter of the Cloudflare provider plugin: process
// 1 of its container. One container serves one connection (one token, one
// account, at most one tunnel). It answers the actions connect, status and
// disconnect, makes Cloudflare hold the hosts of edge/converge (a route in the
// tunnel's configuration and a proxied CNAME each) and runs cloudflared as a
// child for the tunnel.
package main

import (
	"fmt"
	"os"
	"runtime/debug"

	"github.com/podos-org/podos-plugins/internal/adapter"
	"github.com/podos-org/podos-plugins/sdk"
)

func main() {
	// First of all: before the hello brings the token into this memory.
	if err := hardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "plugin: cannot make the process non-dumpable:", err)
		os.Exit(1)
	}
	debug.SetGCPercent(25)
	if err := adapter.NoCoreDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "plugin: cannot set RLIMIT_CORE to 0:", err)
	}
	p := newPlugin(options{})
	p.startIPs() // reads Cloudflare's address list beside the hello
	sdk.Main(p.sdkPlugin())
	p.shutdown()
}

// shutdown stops cloudflared after SIGTERM.
func (p *plugin) shutdown() {
	p.stopIPs()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sup != nil {
		p.sup.stop()
		p.sup = nil
	}
}
