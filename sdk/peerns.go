package sdk

import (
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

// EnvSamePIDNamespace, set to "1", turns the check of the hook server's peer
// off (Options.SamePIDNamespace does the same in code). A plugin in its
// container never sets it: it is for the tests, where the plugin and the fake
// core are processes of one pid namespace.
const EnvSamePIDNamespace = "PODOS_PLUGIN_SAME_PIDNS"

// peerGuard wraps the listener of plugin.sock (round 14d, Q5). Only the core
// calls the hooks, and the core is outside the plugin's pid namespace; every
// process inside it (a helper of the plugin, or a program that shares the
// container such as cloudflared) is refused before a byte is read.
//
// outside is the platform's check: whether the peer of c is outside our pid
// namespace. A peer it cannot judge is refused as well.
type peerGuard struct {
	net.Listener
	log     *slog.Logger
	outside func(net.Conn) (bool, error)
	lastLog atomic.Int64 // unix seconds of the last refusal logged: one a second
}

// newPeerGuard wraps ln with the platform's check; where the platform has none
// it returns ln itself.
func newPeerGuard(ln net.Listener, log *slog.Logger) net.Listener {
	if peerOutside == nil {
		return ln
	}
	return &peerGuard{Listener: ln, log: log, outside: peerOutside}
}

func (g *peerGuard) Accept() (net.Conn, error) {
	for {
		c, err := g.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ok, perr := g.outside(c)
		if perr == nil && ok {
			return c, nil
		}
		_ = c.Close()
		if now := time.Now().Unix(); g.lastLog.Swap(now) != now {
			reason := "the peer is in the plugin's own pid namespace"
			if perr != nil {
				reason = "the peer's credentials cannot be read"
			}
			g.log.Warn("hook connection refused", "reason", reason)
		}
	}
}
