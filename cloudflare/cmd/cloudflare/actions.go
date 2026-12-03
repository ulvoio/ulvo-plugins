package main

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// status tells what is known: the token, the zones, the permission that is
// missing, the tunnel and its connections, the last error. It always ends
// well when it could say something.
func (p *plugin) status(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_ = p.say(out, "connection: %s, tunnel %s", orNone(p.connection), onOff(p.tunnelOn))
	if err := p.needAPI(); err != nil {
		_ = p.say(out, "token: not in this run")
		return p.statusTail(out)
	}
	if err := p.api.verifyToken(ctx, p.accountID); err != nil {
		_ = p.say(out, "token: not valid (%s)", err)
		return p.statusTail(out)
	}
	_ = p.say(out, "token: valid")
	zones, err := p.api.zones(ctx)
	switch {
	case err != nil && forbidden(err):
		_ = p.say(out, "permission missing: %s", permZone)
	case err != nil:
		_ = p.say(out, "zones: cannot list (%s)", err)
	default:
		p.zoneCache, p.zoneAt = append([]zone{}, zones...), time.Now()
		_ = p.say(out, "zones: %s", orNone(strings.Join(zoneNames(zones), ", ")))
		if len(zones) > 0 {
			if _, err := p.api.records(ctx, zones[0].ID, url.Values{"per_page": {"1"}}); forbidden(err) {
				_ = p.say(out, "permission missing: %s", permDNS)
			}
		}
	}
	if !p.tunnelOn {
		return p.statusTail(out)
	}
	if p.accountID == "" || p.tunnelID == "" {
		_ = p.say(out, "tunnel: not made yet")
		return p.statusTail(out)
	}
	t, err := p.api.tunnel(ctx, p.accountID, p.tunnelID)
	switch {
	case forbidden(err):
		_ = p.say(out, "permission missing: %s", permTunnel)
	case err != nil:
		_ = p.say(out, "tunnel: cannot read (%s)", err)
	default:
		_ = p.say(out, "tunnel: %s (%s), %s at Cloudflare", t.Name, t.ID, t.Status)
	}
	if p.sup == nil {
		_ = p.say(out, "cloudflared: not running")
	} else {
		running, conns, last := p.sup.state(ctx)
		if running {
			_ = p.say(out, "cloudflared: running, %d connection(s) to Cloudflare", conns)
		} else {
			_ = p.say(out, "cloudflared: not running (%s)", orNone(last))
		}
	}
	return p.statusTail(out)
}

func (p *plugin) statusTail(out sdk.LineWriter) error {
	_ = p.say(out, "last error: %s", orNone(p.lastErr))
	return nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// disconnect removes what we made at Cloudflare in the order records, routes,
// connections, tunnel (R7, R15). A step that fails does not stop the others;
// what stays is said, and the action then ends with an error: it never
// fails silently.
func (p *plugin) disconnect(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sup != nil {
		p.sup.stop()
		p.sup = nil
	}
	if !p.tunnelOn {
		_ = p.say(out, "the tunnel is off: nothing was made at Cloudflare")
		return nil
	}
	if err := p.needAPI(); err != nil {
		_ = p.say(out, "stays at Cloudflare: tunnel %s, its routes and the DNS records marked %s (no token in this run)", p.tunnelName(), p.mark())
		return p.fail(fmt.Errorf("cannot reach Cloudflare: %w", err))
	}
	var stays []string
	stay := func(what string, err error) {
		stays = append(stays, what)
		_ = p.say(out, "stays: %s (%s)", what, clean(err.Error(), p.token))
	}
	if p.accountID == "" {
		_ = p.say(out, "no account was ever found: nothing was made at Cloudflare")
		return nil
	}
	// R7: the stored id counts only when Cloudflare says that tunnel carries
	// our exact name (after a restore it may be another server's tunnel).
	// An id seen in this run is not asked again here, so that the public
	// records still go first when the tunnel API is down.
	known, err := p.ownTunnel(ctx, false)
	if err != nil {
		stay("tunnel "+p.tunnelName()+" and what belongs to it", err)
		return p.staysError(stays)
	}
	if !known {
		_ = p.say(out, "no tunnel %s: nothing to remove", p.tunnelName())
		return nil
	}
	// 1. Records: ours on the three marks only.
	zones, err := p.api.zones(ctx)
	if err != nil {
		stay("DNS records marked "+p.mark()+" (the zones cannot be listed)", err)
	}
	removed := 0
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		recs, err := p.api.records(ctx, z.ID, url.Values{"type": {"CNAME"}, "content": {p.recordTarget()}})
		if err != nil {
			stay("DNS records in "+z.Name, err)
			continue
		}
		for _, r := range recs {
			if !p.ours(r) {
				continue
			}
			if err := p.api.deleteRecord(ctx, z.ID, r.ID); err != nil {
				stay("DNS record "+r.Name, err)
			} else {
				removed++
			}
		}
	}
	_ = p.say(out, "records removed: %d", removed)
	// 2. Routes: ours out, the others as they are.
	cfg, err := p.api.getConfig(ctx, p.accountID, p.tunnelID)
	if err != nil {
		stay("the tunnel's routes", err)
	} else {
		ingress, _ := p.buildIngress(cfg, nil)
		if routeSig(ingressRules(cfg)) != routeSig(ingress) {
			cfg["ingress"] = ingress
			if err := p.api.putConfig(ctx, p.accountID, p.tunnelID, cfg); err != nil {
				stay("the tunnel's routes", err)
			}
		}
	}
	// 3 and 4. Connections, then the tunnel; 1022 shortly after a stop is
	// retried.
	// Looked at again right before the two deletes of the tunnel itself.
	if known, err := p.ownTunnel(ctx, true); err != nil {
		stay("tunnel "+p.tunnelName(), err)
		return p.staysError(stays)
	} else if !known {
		_ = p.say(out, "tunnel %s is gone: nothing more to remove", p.tunnelName())
		return p.staysError(stays)
	}
	if err := p.api.deleteConnections(ctx, p.accountID, p.tunnelID); err != nil {
		stay("the tunnel's connections", err)
	}
	var derr error
	for attempt := 0; attempt < 6; attempt++ {
		if derr = p.api.deleteTunnel(ctx, p.accountID, p.tunnelID); derr == nil || !isCode(derr, 1022) {
			break
		}
		sleep := p.opts.sleep
		if sleep == nil {
			sleep = sleepCtx
		}
		if err := sleep(ctx, p.opts.retryWait); err != nil {
			derr = err
			break
		}
	}
	switch {
	case derr == nil || isStatus(derr, 404):
		_ = p.say(out, "tunnel %s removed", p.tunnelName())
		p.tunnelID = ""
	default:
		stay("tunnel "+p.tunnelName(), derr)
	}
	return p.staysError(stays)
}

func (p *plugin) staysError(stays []string) error {
	if len(stays) == 0 {
		return nil
	}
	return p.fail(fmt.Errorf("disconnect is incomplete; at Cloudflare stays: %s", strings.Join(stays, "; ")))
}
