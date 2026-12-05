package main

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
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
		p.statusRecords(ctx, out, zones)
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

// statusRecords is the tunnel-off part of status: per host the kind and the
// record as the last converge saw them, per zone the SSL/TLS mode, and every
// permission that is missing, by name.
func (p *plugin) statusRecords(ctx context.Context, out sdk.LineWriter, zones []zone) {
	_ = p.say(out, "address: %s", orNone(p.lastAddress))
	_ = p.say(out, "%s", p.ipsStatusLine(ctx))
	hosts := make([]string, 0, len(p.hostState))
	for h := range p.hostState {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		a := p.hostState[h]
		line := fmt.Sprintf("host %s: %s", h, a.Kind)
		if a.Detail != "" {
			line += " (" + a.Detail + ")"
		}
		if a.Error != "" {
			line += ", fault: " + a.Error
		}
		_ = p.say(out, "%s", line)
	}
	if len(hosts) == 0 {
		_ = p.say(out, "hosts: none seen yet in this run")
	}
	settingsDenied := false
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		mode, err := p.api.zoneSSL(ctx, z.ID)
		switch {
		case err != nil && (forbidden(err) || isCode(err, 9109)):
			settingsDenied = true
			_ = p.say(out, "zone %s: SSL/TLS mode not readable", z.Name)
		case err != nil:
			_ = p.say(out, "zone %s: SSL/TLS mode cannot be read (%s)", z.Name, err)
		case mode == "flexible" || mode == "off":
			_ = p.say(out, "zone %s: SSL/TLS mode %s: %s", z.Name, mode, modeFault(mode))
		default:
			_ = p.say(out, "zone %s: SSL/TLS mode %s", z.Name, mode)
		}
	}
	if settingsDenied || p.denySettings {
		_ = p.say(out, "permission missing: %s", permSettingsRead)
	}
	if p.denyDNS {
		_ = p.say(out, "permission missing: %s", permDNS)
	}
	switch {
	case p.denySign:
		_ = p.say(out, "permission missing: %s (the last certificate request was refused)", permSSLEdit)
	case p.signed:
		_ = p.say(out, "%s: works (a certificate was signed with this token)", permSSLEdit)
	default:
		_ = p.say(out, "%s cannot be checked before the first certificate is signed: a list without it is no promise that the token has it", permSSLEdit)
	}
}

func (p *plugin) statusTail(out sdk.LineWriter) error {
	p.statusLogins(out)    // round 14e (login.go)
	p.statusPurge(out)     // round 14f (purge.go)
	p.statusEdgeAllow(out) // round 14g (edgeallow.go)
	p.statusBackupR2(out)  // round 14h (backup_r2.go)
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
// fails silently. After those steps, with the tunnel on or off, every A and
// TXT record of this connection goes too (14b).
func (p *plugin) disconnect(ctx context.Context, _ sdk.Args, out sdk.LineWriter) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sup != nil {
		p.sup.stop()
		p.sup = nil
	}
	p.unreadable = map[string]bool{}
	// The console goes first (14d): its route and record, then Access.
	var cstays []string
	if p.tunnelOn && p.api != nil && p.accountID != "" {
		cstays = p.removeConsole(ctx, out, "", false)
	}
	// Round 14g: each zone's edge rule (last before the records, 14g section 4).
	cstays = append(cstays, p.removeEdgeAllow(ctx, out)...) // edgeallow.go
	var terr error
	if p.tunnelOn {
		terr = p.disconnectTunnel(ctx, out)
	} else {
		_ = p.say(out, "the tunnel is off: no tunnel was made")
	}
	// Round 14e (E4, fix list row 15): the logins' Access objects go after
	// the tunnel's routes; while the tunnel could not be removed they stay.
	if terr == nil {
		cstays = append(cstays, p.removeLogins(ctx, out)...) // login.go
	} else if p.api != nil && p.accountID != "" {
		why := terr.Error()
		if len(p.tunnelStays) > 0 {
			why = strings.Join(p.tunnelStays, "; ")
		}
		_ = p.say(out, "stays: the logins' Access objects, removed only after the tunnel's part is complete, which is not: %s", clean(why, p.token))
		cstays = append(cstays, "the logins' Access objects")
	}
	var stays []string
	if terr == nil || p.api != nil { // without a token the tunnel's part said it all
		stays = p.removeOwnRecords(ctx, out)
	}
	stays = append(cstays, stays...)
	switch {
	case len(stays) == 0:
		return terr
	case terr != nil:
		return p.fail(fmt.Errorf("%s; also stays: %s", terr.Error(), strings.Join(stays, "; ")))
	}
	return p.staysError(stays)
}

// removeOwnRecords deletes the A records and the TXT records that carry this
// server's and this connection's mark, in every zone of the token (Q1, Q2).
// A record made by hand, or by another connection, stays and is said so. It
// returns what could not be removed.
func (p *plugin) removeOwnRecords(ctx context.Context, out sdk.LineWriter) (stays []string) {
	stay := func(what string, err error) {
		stays = append(stays, what)
		_ = p.say(out, "stays: %s (%s)", what, clean(err.Error(), p.token))
	}
	if err := p.needAPI(); err != nil {
		stay("the A and TXT records marked "+p.recordMark()+" (no token in this run)", err)
		return stays
	}
	zones, err := p.api.zones(ctx)
	if err != nil {
		stay("the A and TXT records marked "+p.recordMark()+" (the zones cannot be listed)", err)
		return stays
	}
	removed := 0
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		recs, err := p.api.records(ctx, z.ID, url.Values{"comment.startswith": {p.recordMark()}})
		if err != nil {
			if p.skipUnreadable(out, z, err) {
				continue
			}
			stay("DNS records in "+z.Name, err)
			continue
		}
		for _, r := range recs {
			if !p.oursA(r) && !p.oursTXT(r) { // checked again right before the delete
				continue
			}
			if err := p.api.deleteRecord(ctx, z.ID, r.ID); err != nil && !isStatus(err, 404) {
				stay("DNS record "+r.Name, err)
			} else {
				removed++
			}
		}
	}
	_ = p.say(out, "A and TXT records removed: %d", removed)
	_ = p.say(out, "stays: every record that does not carry the mark %s (records made by hand or by another connection)", p.recordMark())
	return stays
}

// disconnectTunnel is the tunnel's part of disconnect.
func (p *plugin) disconnectTunnel(ctx context.Context, out sdk.LineWriter) error {
	if err := p.needAPI(); err != nil {
		_ = p.say(out, "stays at Cloudflare: tunnel %s, its routes and the DNS records marked %s (no token in this run)", p.tunnelName(), p.tunnelMark())
		return p.fail(fmt.Errorf("cannot reach Cloudflare: %w", err))
	}
	var stays []string
	p.tunnelStays = nil
	stay := func(what string, err error) {
		stays = append(stays, what)
		why := clean(err.Error(), p.token)
		p.tunnelStays = append(p.tunnelStays, what+" ("+why+")")
		_ = p.say(out, "stays: %s (%s)", what, why)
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
		stay("DNS records marked "+p.tunnelMark()+" (the zones cannot be listed)", err)
	}
	removed := 0
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		recs, err := p.api.records(ctx, z.ID, url.Values{"type": {"CNAME"}, "content": {p.recordTarget()}})
		if err != nil {
			if p.skipUnreadable(out, z, err) {
				continue
			}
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

// skipUnreadable is true for a zone whose records the token has no right to
// read (the account lists zones the token holds no DNS permission on): no
// record or rule of ours can be there, so it does not make the run incomplete.
// It is named once per disconnect.
func (p *plugin) skipUnreadable(out sdk.LineWriter, z zone, err error) bool {
	if !forbidden(err) {
		return false
	}
	if !p.unreadable[z.ID] {
		if p.unreadable != nil {
			p.unreadable[z.ID] = true
		}
		_ = p.say(out, "zone %s: not readable with this token, nothing of ours can be there", z.Name)
	}
	return true
}

func (p *plugin) staysError(stays []string) error {
	if len(stays) == 0 {
		return nil
	}
	return p.fail(fmt.Errorf("disconnect is incomplete; at Cloudflare stays: %s", strings.Join(stays, "; ")))
}
