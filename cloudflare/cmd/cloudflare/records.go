package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// The tunnel-off mode (14b, notes M2 to M5 and the review's Q1 and Q2): the
// plugin makes one A record per host that points at the server's address,
// proxied by default, and says for every host whether Cloudflare carries it
// (proxied) or not (direct).

const (
	maxComment   = 100 // Cloudflare's limit for a record's comment
	maxScopeText = 40  // longest connection id that goes into a comment as it is

	detailOurs   = "record made by Ulvo"
	detailNotOur = "record not made by Ulvo"
)

// commentScope is the connection id as it goes into comments. A short id is
// kept as it is; a longer one becomes its first 31 characters, "~" and the
// first 8 hex digits of its SHA-256, so the comment always fits and two long
// ids still differ.
func commentScope(id string) string {
	if len(id) <= maxScopeText {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return id[:maxScopeText-9] + "~" + hex.EncodeToString(sum[:4])
}

// recordMark is the start of the comment of everything the connection writes:
// ulvo:<server id>:<connection id> (Q1).
func (p *plugin) recordMark() string { return "ulvo:" + p.serverID + ":" + p.connID }

// recordMarkFor is the comment of an A record written for an address (Q2):
// the address the record was written with is part of it.
func (p *plugin) recordMarkFor(address string) string { return p.recordMark() + ":" + address }

// oursA is Q2: a record is ours when its comment is this server's and this
// connection's, it is of type A and its content equals the address in the
// comment. A record whose content somebody changed by hand is not ours.
func (p *plugin) oursA(r dnsRecord) bool {
	return r.Type == "A" && r.Comment == p.recordMarkFor(r.Content)
}

// oursTXT is a challenge record of this connection.
func (p *plugin) oursTXT(r dnsRecord) bool {
	return r.Type == "TXT" && r.Comment == p.recordMark()
}

func parseAddress(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return "", false
	}
	return a.String(), true
}

const detailDeep = ", DNS only: Cloudflare's free certificate does not cover this name"

// notCovered reports whether Cloudflare's free certificate does not cover
// host in zoneName: a name two or more levels under the zone, or a wildcard
// below the first level (*.a.example.com). *.example.com is covered.
func notCovered(host, zoneName string) bool {
	zoneName = lower(zoneName)
	wild := strings.HasPrefix(host, "*.")
	base := baseName(host)
	if base == zoneName {
		return false
	}
	levels := strings.Count(strings.TrimSuffix(base, "."+zoneName), ".") + 1
	if wild {
		return levels >= 1
	}
	return levels >= 2
}

func proxiedKind(proxied bool) string {
	if proxied {
		return sdk.EdgeKindProxied
	}
	return sdk.EdgeKindDirect
}

func baseName(host string) string { return strings.TrimPrefix(host, "*.") }

// convergeRecords is edge/converge with the tunnel off.
func (p *plugin) convergeRecords(ctx context.Context, r sdk.EdgeRequest, hosts []hostClass) (sdk.EdgeResponse, error) {
	if p.api == nil {
		return sdk.EdgeResponse{}, sdk.Errorf(sdk.CodeUnavailable, "no token in this run: connect again")
	}
	addr, ok := parseAddress(r.Address)
	if !ok {
		// Not refused: a refusal holds the host and a working host would lose
		// its renewals (an answer never removes a working path).
		for i := range hosts {
			hosts[i].answer = answer(sdk.EdgeKindOutside, "this connection has no address: run ulvo cloudflare connect again", "")
		}
		return respond(hosts), nil
	}
	if len(p.recordMarkFor(addr)) > maxComment {
		return refuseAll(hosts, "the record's comment would be longer than Cloudflare allows"), nil
	}
	p.lastAddress = addr
	zones, err := p.tokenZones(ctx, false)
	if err != nil {
		if forbidden(err) {
			return refuseAll(hosts, "the token cannot list zones: it needs the permission "+permZone), nil
		}
		return sdk.EdgeResponse{}, err
	}
	// known is the count before the cut: the look for a new zone below compares
	// with it (compared with the cut list, a token with more zones than
	// maxScanZones made this function call itself without end).
	known := len(zones)
	if len(zones) > maxScanZones {
		zones = zones[:maxScanZones]
	}
	anyOutside := false
	for i := range hosts {
		h := &hosts[i]
		switch z, _ := zoneOf(baseName(h.host), zones); {
		case !validHost(baseName(h.host)):
			h.answer, h.done = answer(sdk.EdgeKindRefused, "", "this is not a valid host name"), true
		case z == nil:
			anyOutside = true
			h.answer, h.done = answer(sdk.EdgeKindOutside, "no zone of this token contains this name", ""), true
		default:
			h.zone = z
		}
	}
	if anyOutside {
		if fresh, err := p.tokenZones(ctx, true); err == nil && len(fresh) != known {
			return p.converge(ctx, r) // a zone was added since the last look
		}
	}
	if err := p.syncRecords(ctx, zones, hosts, addr); err != nil {
		return sdk.EdgeResponse{}, err
	}
	p.checkZoneModes(ctx, zones, hosts)
	res := respond(hosts)
	p.hostState = make(map[string]sdk.EdgeAnswer, len(res.Hosts))
	for _, a := range res.Hosts {
		p.hostState[a.Host] = a
	}
	return res, nil
}

// syncRecords reads every record of each zone once, deletes our A records of
// hosts that left, and settles every asked host.
func (p *plugin) syncRecords(ctx context.Context, zones []zone, hosts []hostClass, addr string) error {
	candidates := map[string][]*hostClass{}
	for i := range hosts {
		if h := &hosts[i]; !h.done {
			candidates[h.zone.ID] = append(candidates[h.zone.ID], h)
		}
	}
	asked := hostSet(hosts)
	p.denyDNS = false
	for _, z := range zones {
		recs, err := p.api.records(ctx, z.ID, url.Values{})
		if err != nil {
			if forbidden(err) {
				p.denyDNS = true
				for _, h := range candidates[z.ID] {
					h.answer, h.done = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permDNS+" for this zone"), true
				}
				continue
			}
			return err
		}
		byName := map[string][]dnsRecord{}
		for _, r := range recs {
			n := lower(r.Name)
			byName[n] = append(byName[n], r)
		}
		names := make([]string, 0, len(byName))
		for n := range byName {
			names = append(names, n)
		}
		sort.Strings(names)
		// A host that left the request: our A record goes. The comment and the
		// type decide, not the content: the address may have changed since.
		for _, n := range names {
			if _, keep := asked[n]; keep {
				continue
			}
			for _, r := range byName[n] {
				if !p.oursA(r) {
					continue
				}
				if err := p.api.deleteRecord(ctx, z.ID, r.ID); err != nil && !isStatus(err, 404) {
					if forbidden(err) {
						p.denyDNS = true
						continue
					}
					return err
				}
			}
		}
		for _, h := range candidates[z.ID] {
			if h.keep {
				if err := p.settleKeep(ctx, z, h, byName[h.host], addr); err != nil {
					return err
				}
				continue
			}
			if err := p.settleHost(ctx, z, h, byName[h.host], addr); err != nil {
				return err
			}
		}
	}
	return nil
}

// settleHost is M4 for one host: rs are the records of that exact name.
func (p *plugin) settleHost(ctx context.Context, z zone, h *hostClass, rs []dnsRecord, addr string) error {
	var ours, other *dnsRecord
	for i := range rs {
		r := &rs[i]
		switch {
		case r.Type == "NS":
			h.answer = answer(sdk.EdgeKindOutside, "an NS record of that name exists; it is left alone", "")
			return nil
		case p.oursA(*r):
			if ours == nil {
				ours = r
			}
		case r.Type == "A" || r.Type == "AAAA" || r.Type == "CNAME":
			if other == nil {
				other = r
			}
		}
	}
	switch {
	case ours != nil:
		if ours.Content != addr {
			if err := p.api.moveRecord(ctx, z.ID, ours.ID, addr, p.recordMarkFor(addr)); err != nil {
				return p.recordFault(h, err)
			}
		}
		h.answer = answer(proxiedKind(ours.Proxied), detailOurs, "")
	case other != nil && other.Type == "A" && !other.Proxied && other.Content != addr:
		h.answer = answer(sdk.EdgeKindOutside, detailNotOur+" points to another address", "")
	case other != nil:
		h.answer = answer(proxiedKind(other.Proxied), detailNotOur, "")
	default:
		deep := notCovered(h.host, z.Name)
		if err := p.api.createA(ctx, z.ID, h.host, addr, p.recordMarkFor(addr), !deep); err != nil {
			return p.recordFault(h, err)
		}
		if deep {
			h.answer = answer(sdk.EdgeKindDirect, detailOurs+detailDeep, "")
		} else {
			h.answer = answer(sdk.EdgeKindPending, "record made; waiting to see it", "")
		}
	}
	return nil
}

// settleKeep is settleHost for a host whose TLS mode is not auto (the
// request's keep): it makes nothing and deletes nothing. A record of ours is
// moved when the address changed, as for any record of ours, and the answer
// follows its field; in every other case (no record, a record that is not
// ours, an NS record) the host is outside and nothing is changed. A failed
// move leaves the record where it is and still answers for it.
func (p *plugin) settleKeep(ctx context.Context, z zone, h *hostClass, rs []dnsRecord, addr string) error {
	var ours *dnsRecord
	for i := range rs {
		if p.oursA(rs[i]) {
			ours = &rs[i]
			break
		}
	}
	if ours == nil {
		h.answer = answer(sdk.EdgeKindOutside, "no record made by Ulvo exists for this name, and none is made while its tls is not auto", "")
		return nil
	}
	if ours.Content != addr {
		if err := p.api.moveRecord(ctx, z.ID, ours.ID, addr, p.recordMarkFor(addr)); err != nil {
			switch {
			case forbidden(err):
				p.denyDNS = true
			case !isAPIError(err), isStatus(err, 429):
				return err
			}
		}
	}
	h.answer = answer(proxiedKind(ours.Proxied), detailOurs, "")
	return nil
}

// recordFault turns a failed write into the host's answer. An error that is
// not an answer of the API, or a 429, ends the converge (it is retried).
func (p *plugin) recordFault(h *hostClass, err error) error {
	switch {
	case forbidden(err):
		p.denyDNS = true
		h.answer = answer(sdk.EdgeKindRefused, "", "the token lacks the permission "+permDNS+" for this zone")
	case isCode(err, 81053) || isCode(err, 81057) || isCode(err, 81058):
		h.answer = answer(sdk.EdgeKindOutside, "a DNS record of that name exists that Ulvo could not read; it is left alone", "")
	case !isAPIError(err), isStatus(err, 429):
		return err
	default:
		h.answer = answer(sdk.EdgeKindPending, "retrying: "+err.Error(), "")
	}
	return nil
}

// modeFault is M5's sentence for a zone whose mode makes visitors loop.
func modeFault(mode string) string {
	if mode == "off" {
		return "the zone's SSL/TLS mode is Off: visitors cannot use HTTPS; set it to Full (strict) in Cloudflare"
	}
	return "the zone's SSL/TLS mode is Flexible: visitors get a redirect loop; set it to Full (strict) in Cloudflare"
}

const modeDenied = "the token lacks " + permSettingsRead + ": the zone's SSL/TLS mode is not checked"

// checkZoneModes reads each zone's SSL/TLS mode once, for the zones that hold
// a proxied host, and puts what is wrong into the hosts' answers (M5). It
// sets nothing at Cloudflare.
func (p *plugin) checkZoneModes(ctx context.Context, zones []zone, hosts []hostClass) {
	p.denySettings = false
	p.zoneModes = map[string]string{}
	for _, z := range zones {
		var mine []*hostClass
		for i := range hosts {
			if h := &hosts[i]; h.zone != nil && h.zone.ID == z.ID && !h.keep && h.answer.Kind == sdk.EdgeKindProxied {
				mine = append(mine, h)
			}
		}
		if len(mine) == 0 {
			continue
		}
		mode, err := p.api.zoneSSL(ctx, z.ID)
		switch {
		case err != nil && (forbidden(err) || isCode(err, 9109)):
			p.denySettings = true
			for _, h := range mine {
				h.answer.Detail = clean(h.answer.Detail + "; " + modeDenied)
			}
		case err != nil:
			p.zoneModes[z.Name] = "" // not readable now; the next converge tries again
		default:
			p.zoneModes[z.Name] = mode
			if mode == "flexible" || mode == "off" {
				for _, h := range mine {
					h.answer.Error = clean(modeFault(mode))
				}
			}
		}
	}
}
