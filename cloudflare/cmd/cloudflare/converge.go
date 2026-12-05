package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

const (
	zonesMaxAge    = 5 * time.Minute
	zonesRetryAge  = time.Minute // a host in no zone makes the list worth a new look
	maxScanZones   = 50
	hostMaxLen     = 253
	targetSuffix   = ".cfargotunnel.com"
	catchAllTarget = "http_status:404"
)

// hostClass is what one host of the request turned out to be.
type hostClass struct {
	host   string
	zone   *zone
	answer sdk.EdgeAnswer
	done   bool // answered already: outside or refused
	// keep is a host whose TLS mode is not auto (EdgeHost.Keep): nothing is
	// made for it and a record of ours that exists is never deleted.
	keep bool
	// fresh is set when this call made something for the host, so the
	// answer is pending until the next call has seen it.
	fresh bool
}

// tunnelMark is the comment of the tunnel's CNAME records (14a). The records
// of the tunnel-off mode carry recordMark and recordMarkFor instead.
func (p *plugin) tunnelMark() string { return "ulvo:" + p.serverID }

func (p *plugin) recordTarget() string { return p.tunnelID + targetSuffix }

func (p *plugin) routeService() string { return "http://" + p.edgeTarget }

// ours is R7: a record is ours only on three marks together.
func (p *plugin) ours(r dnsRecord) bool {
	return p.tunnelID != "" && r.Type == "CNAME" && r.Comment == p.tunnelMark() &&
		strings.EqualFold(r.Content, p.recordTarget())
}

func answer(kind, detail, errText string) sdk.EdgeAnswer {
	return sdk.EdgeAnswer{Kind: kind, Detail: clean(detail), Error: clean(errText)}
}

func validHost(h string) bool {
	if h == "" || len(h) > hostMaxLen || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// zoneOf is the zone of a host: the longest zone name the host equals or ends
// with. twoLevels is true when the host lies deeper than one level under it.
func zoneOf(host string, zones []zone) (z *zone, twoLevels bool) {
	for i := range zones {
		n := lower(zones[i].Name)
		if host == n || strings.HasSuffix(host, "."+n) {
			if z == nil || len(n) > len(z.Name) {
				z = &zones[i]
			}
		}
	}
	if z == nil {
		return nil, false
	}
	n := lower(z.Name)
	return z, host != n && strings.Contains(strings.TrimSuffix(host, "."+n), ".")
}

func (p *plugin) tokenZones(ctx context.Context, needFresh bool) ([]zone, error) {
	age := time.Since(p.zoneAt)
	if p.zoneCache != nil && age < zonesMaxAge && !(needFresh && age > zonesRetryAge) {
		return p.zoneCache, nil
	}
	zs, err := p.api.zones(ctx)
	if err != nil {
		return nil, err
	}
	p.zoneCache, p.zoneAt = zs, time.Now()
	if p.zoneCache == nil {
		p.zoneCache = []zone{}
	}
	return p.zoneCache, nil
}

// ConvergeEdge makes Cloudflare hold exactly the request's hosts: one route
// in the tunnel's configuration and one proxied CNAME each, and nothing of
// ours for any other host.
func (p *plugin) ConvergeEdge(ctx context.Context, r sdk.EdgeRequest) (sdk.EdgeResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	// With the tunnel on a keep host gets nothing: it is not in the request,
	// so its route and CNAME go as for any host that left, and it is answered
	// outside. With the tunnel off keep hosts are settled by convergeRecords.
	var kept []sdk.EdgeHost
	if p.tunnelOn {
		r, kept = withoutKeep(r)
	}
	// The console's proof comes first: the own domain is routed only when
	// the Access application in front of it has been seen.
	run := p.prepareConsole(ctx, &r)
	// Round 14e: the logins' Access objects before the routes and the CNAMEs
	// (fix list row 15); their answers and the sweep after.
	logins := p.prepareLogins(ctx, r) // login.go
	res, err := p.converge(ctx, r)
	p.preserve = nil
	if err == nil {
		p.finishConsole(run, &res)
		// Rounds 14e and 14g, after the hosts are settled: the logins in
		// front of edge hosts and the zones' edge rules.
		p.finishLogins(ctx, logins, &res) // login.go
		p.convergeEdgeAllow(ctx, r, &res) // edgeallow.go
		for _, h := range kept {
			res.Hosts = append(res.Hosts, sdk.EdgeAnswer{Host: lower(strings.TrimSpace(h.Host)), Kind: sdk.EdgeKindOutside,
				Detail: "this domain's tls is not auto: the tunnel carries only auto domains"})
		}
	}
	if err == nil && !p.tunnelOn {
		res.Sources = p.ips.sources()
	}
	if err != nil {
		p.lastErr = clean(err.Error(), p.token)
		var se *sdk.Error
		if errors.As(err, &se) {
			return sdk.EdgeResponse{}, err
		}
		return sdk.EdgeResponse{}, sdk.Errorf(sdk.CodeUnavailable, "%s", p.lastErr)
	}
	return res, nil
}

// withoutKeep splits the hosts to keep from the request.
func withoutKeep(r sdk.EdgeRequest) (sdk.EdgeRequest, []sdk.EdgeHost) {
	var kept []sdk.EdgeHost
	hosts := make([]sdk.EdgeHost, 0, len(r.Hosts))
	for _, h := range r.Hosts {
		if h.Keep {
			kept = append(kept, h)
		} else {
			hosts = append(hosts, h)
		}
	}
	r.Hosts = hosts
	return r, kept
}

func (p *plugin) converge(ctx context.Context, r sdk.EdgeRequest) (sdk.EdgeResponse, error) {
	if r.ServerID != "" && r.ServerID != p.serverID {
		return sdk.EdgeResponse{}, sdk.Errorf(sdk.CodeInvalid, "the request is for another server id")
	}
	hosts := make([]hostClass, len(r.Hosts))
	for i, h := range r.Hosts {
		hosts[i].host, hosts[i].keep = lower(strings.TrimSpace(h.Host)), h.Keep
	}
	if !p.tunnelOn {
		return p.convergeRecords(ctx, r, hosts)
	}
	if p.api == nil {
		return sdk.EdgeResponse{}, sdk.Errorf(sdk.CodeUnavailable, "no token in this run: connect again")
	}
	if p.accountID == "" {
		for i := range hosts {
			hosts[i].answer = answer(sdk.EdgeKindRefused, "", "this connection has no account yet: run connect")
		}
		return respond(hosts), nil
	}
	// R7: nothing is written before the stored tunnel is known to be ours.
	known, err := p.ownTunnel(ctx, false)
	if err != nil {
		if forbidden(err) {
			return refuseAll(hosts, "the token lacks the permission "+permTunnel), nil
		}
		return sdk.EdgeResponse{}, err
	}
	if !known {
		p.cache = cacheEntry{}
		return refuseAll(hosts, "the tunnel is not made yet: run connect"), nil
	}

	key := cacheKey(hosts)
	if p.cache.ans != nil && p.cache.key == key && time.Since(p.cache.at) < p.opts.restTTL {
		return p.cache.response(hosts), nil
	}

	zones, err := p.tokenZones(ctx, false)
	if err != nil {
		if forbidden(err) {
			return refuseAll(hosts, "the token cannot list zones: it needs the permission "+permZone), nil
		}
		return sdk.EdgeResponse{}, err
	}
	anyOutside := false
	for i := range hosts {
		h := &hosts[i]
		switch z, two := zoneOf(h.host, zones); {
		case strings.HasPrefix(h.host, "*."):
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", "a wildcard cannot go through the tunnel"), true
		case !validHost(h.host):
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", "this is not a valid host name"), true
		case z == nil:
			anyOutside = true
			h.answer, h.done = answer(sdk.EdgeKindOutside, "no zone of this token contains this name", ""), true
		case two:
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", fmt.Sprintf(
				"%s is more than one level under the zone %s. Cloudflare's free certificate covers one level: use a name like app-x.%s, or add that zone to the token",
				h.host, z.Name, z.Name)), true
		default:
			h.zone = z
		}
	}
	if anyOutside {
		if fresh, err := p.tokenZones(ctx, true); err == nil && len(fresh) != len(zones) {
			return p.converge(ctx, r) // a zone was added since the last look
		}
	}

	if err := p.syncZones(ctx, zones, hosts); err != nil {
		return sdk.EdgeResponse{}, err
	}
	res := respond(hosts)
	settled := true
	for _, h := range res.Hosts {
		if h.Kind == sdk.EdgeKindPending {
			settled = false
		}
	}
	if settled {
		p.cache.key, p.cache.at = key, time.Now()
		p.cache.ans = make([]sdk.EdgeAnswer, len(res.Hosts))
		copy(p.cache.ans, res.Hosts)
	} else {
		p.cache.ans = nil
	}
	return res, nil
}

func cacheKey(hosts []hostClass) string {
	names := make([]string, len(hosts))
	for i, h := range hosts {
		names[i] = h.host
	}
	sort.Strings(names)
	return strings.Join(names, "\n")
}

type cacheEntry struct {
	key string
	ans []sdk.EdgeAnswer
	at  time.Time
}

// response answers a request with the same host set from the stored answers.
func (c cacheEntry) response(hosts []hostClass) sdk.EdgeResponse {
	by := map[string]sdk.EdgeAnswer{}
	for _, a := range c.ans {
		by[a.Host] = a
	}
	for i := range hosts {
		a := by[hosts[i].host]
		hosts[i].answer = a
	}
	return respond(hosts)
}

func respond(hosts []hostClass) sdk.EdgeResponse {
	out := sdk.EdgeResponse{Hosts: make([]sdk.EdgeAnswer, len(hosts))}
	for i, h := range hosts {
		a := h.answer
		a.Host = h.host
		out.Hosts[i] = a
	}
	return out
}

func refuseAll(hosts []hostClass, why string) sdk.EdgeResponse {
	for i := range hosts {
		hosts[i].answer = answer(sdk.EdgeKindRefused, "", why)
	}
	return respond(hosts)
}

// syncZones does the work in the order that never leaves a public CNAME
// pointing at nothing: stale records out, then the routes (stale ones out,
// new ones in), then the records that are missing.
func (p *plugin) syncZones(ctx context.Context, zones []zone, hosts []hostClass) error {
	candidates := map[string][]*hostClass{} // by zone id
	want := map[string]*hostClass{}         // host -> class, the hosts that stay candidates
	for i := range hosts {
		if h := &hosts[i]; !h.done {
			candidates[h.zone.ID] = append(candidates[h.zone.ID], h)
			want[h.host] = h
		}
	}
	// 1. Our records in every zone of the token (one list each).
	have := map[string]map[string]dnsRecord{} // zone id -> name -> record
	denied := map[string]bool{}
	for i, z := range zones {
		if i >= maxScanZones {
			break
		}
		recs, err := p.api.records(ctx, z.ID, url.Values{"type": {"CNAME"}, "content": {p.recordTarget()}})
		if err != nil {
			if forbidden(err) {
				denied[z.ID] = true
				continue
			}
			return err
		}
		m := map[string]dnsRecord{}
		for _, r := range recs {
			if p.ours(r) {
				m[lower(r.Name)] = r
			}
		}
		have[z.ID] = m
	}
	for zid := range denied {
		for _, h := range candidates[zid] {
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permDNS+" for this zone"), true
			delete(want, h.host)
		}
	}
	// 2. A candidate without our record: is there a record of that name?
	for _, z := range zones {
		for _, h := range candidates[z.ID] {
			if h.done {
				continue
			}
			if _, ok := have[z.ID][h.host]; ok {
				continue
			}
			recs, err := p.api.records(ctx, z.ID, url.Values{"name": {h.host}})
			if err != nil {
				return err
			}
			if len(recs) > 0 {
				h.answer, h.done = answer(sdk.EdgeKindOutside, "a DNS record of that name exists that Ulvo did not make; it is left alone", ""), true
				delete(want, h.host)
			}
		}
	}
	// 3. The configuration.
	cfg, err := p.api.getConfig(ctx, p.accountID, p.tunnelID)
	if forbidden(err) {
		for host, h := range want {
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permTunnel), true
			delete(want, host)
		}
		return nil
	}
	if err != nil {
		return err
	}
	foreign, ourRoutes := p.splitRules(cfg)
	for host, h := range want {
		if _, clash := foreign[host]; clash {
			h.answer, h.done = answer(sdk.EdgeKindOutside, "the tunnel already routes this name to another service; it is left alone", ""), true
			delete(want, host)
		}
	}
	// 4. Stale records of ours go first.
	asked := hostSet(hosts)
	for _, z := range zones {
		names := make([]string, 0, len(have[z.ID]))
		for n := range have[z.ID] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if _, keep := want[n]; keep || denied[z.ID] || p.preserve[n] {
				continue
			}
			if _, ok := asked[n]; ok {
				continue // asked but not served for another reason: the record stays
			}
			rec := have[z.ID][n]
			if !p.ours(rec) { // checked again right before the delete
				continue
			}
			if err := p.api.deleteRecord(ctx, z.ID, rec.ID); err != nil && !isStatus(err, 404) {
				return err
			}
		}
	}
	// 5. The routes, in one PUT, when they differ.
	newIngress, wantedHosts := p.buildIngress(cfg, want)
	if routeSig(oldIngress(cfg)) != routeSig(newIngress) {
		cfg2 := map[string]any{}
		for k, v := range cfg {
			cfg2[k] = v
		}
		cfg2["ingress"] = newIngress
		if err := p.api.putConfig(ctx, p.accountID, p.tunnelID, cfg2); err != nil {
			if forbidden(err) {
				for host, h := range want {
					h.answer, h.done = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permTunnel), true
					delete(want, host)
				}
				return nil
			}
			return err
		}
		for _, host := range wantedHosts {
			if _, had := ourRoutes[host]; !had {
				want[host].fresh = true
			}
		}
	}
	// 6. The records that are missing or not proxied.
	for _, z := range zones {
		for _, h := range candidates[z.ID] {
			if h.done {
				continue
			}
			rec, ok := have[z.ID][h.host]
			var err error
			switch {
			case !ok:
				err = p.api.createRecord(ctx, z.ID, h.host, p.recordTarget(), p.tunnelMark())
				h.fresh = true
			case !rec.Proxied:
				err = p.api.proxyRecord(ctx, z.ID, rec.ID)
				h.fresh = true
			}
			if err != nil {
				switch {
				case forbidden(err):
					h.answer, h.done = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permDNS+" for this zone"), true
				case isCode(err, 81053) || isCode(err, 81057) || isCode(err, 81058):
					h.answer, h.done = answer(sdk.EdgeKindOutside, "a DNS record of that name exists that Ulvo did not make; it is left alone", ""), true
				case !isAPIError(err), isStatus(err, 429):
					return err
				default:
					h.answer, h.done = answer(sdk.EdgeKindPending, "retrying: "+err.Error(), ""), true
				}
			}
		}
	}
	for _, h := range want {
		if h.done {
			continue
		}
		if h.fresh {
			h.answer = answer(sdk.EdgeKindPending, "route and record made; waiting to see them", "")
		} else {
			h.answer = answer(sdk.EdgeKindEdge, "tunnel route and record in place", "")
		}
	}
	return nil
}

func hostSet(hosts []hostClass) map[string]struct{} {
	m := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		m[h.host] = struct{}{}
	}
	return m
}

// splitRules separates the hostname rules of the configuration into ours
// (service equals our edge target) and others. Rules without a hostname are
// the catch-all, which is written again.
func (p *plugin) splitRules(cfg map[string]any) (foreign map[string]map[string]any, ours map[string]bool) {
	foreign, ours = map[string]map[string]any{}, map[string]bool{}
	for _, r := range ingressRules(cfg) {
		host, _ := r["hostname"].(string)
		if host == "" {
			continue
		}
		host = lower(host)
		if svc, _ := r["service"].(string); svc == p.routeService() {
			ours[host] = true
		} else {
			foreign[host] = r
		}
	}
	return foreign, ours
}

// splitHas reports whether the configuration has a route of ours for host.
func (p *plugin) splitHas(cfg map[string]any, host string) bool {
	_, ours := p.splitRules(cfg)
	return ours[host]
}

func ingressRules(cfg map[string]any) []map[string]any {
	var out []map[string]any
	if l, ok := cfg["ingress"].([]any); ok {
		for _, x := range l {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func oldIngress(cfg map[string]any) []map[string]any { return ingressRules(cfg) }

// buildIngress is the full list: the rules that are not ours as they were,
// our routes for the wanted hosts sorted, the catch-all last.
func (p *plugin) buildIngress(cfg map[string]any, want map[string]*hostClass) ([]map[string]any, []string) {
	var out []map[string]any
	for _, r := range ingressRules(cfg) {
		host, _ := r["hostname"].(string)
		if host == "" {
			continue
		}
		if svc, _ := r["service"].(string); svc != p.routeService() {
			out = append(out, r)
		}
	}
	hosts := make([]string, 0, len(want))
	for h := range want {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	// A route of ours that must stay as it is (the console host while
	// Cloudflare does not answer) keeps its place among ours, sorted.
	all := hosts
	for h := range p.preserve {
		if _, asked := want[h]; !asked && p.splitHas(cfg, h) {
			all = append(append([]string(nil), all...), h)
		}
	}
	sort.Strings(all)
	for _, h := range all {
		out = append(out, map[string]any{"hostname": h, "service": p.routeService()})
	}
	out = append(out, map[string]any{"service": catchAllTarget})
	return out, hosts
}

// routeSig is what makes two ingress lists the same: hostname and service of
// each rule in order, the catch-all included, and whether a hostname rule has
// more keys (a rule of ours that got an originRequest is then written again).
func routeSig(rules []map[string]any) string {
	var b strings.Builder
	hasCatchAll := false
	for _, r := range rules {
		host, _ := r["hostname"].(string)
		svc, _ := r["service"].(string)
		if host == "" {
			if svc != catchAllTarget {
				return "other catch-all"
			}
			hasCatchAll = true
			continue
		}
		extra := ""
		if len(r) > 2 { // an originRequest or another key: our own rules have none
			extra = "+"
		}
		fmt.Fprintf(&b, "%s>%s%s\n", lower(host), svc, extra)
	}
	if !hasCatchAll {
		return "no catch-all\n" + b.String()
	}
	return b.String() + "*"
}
