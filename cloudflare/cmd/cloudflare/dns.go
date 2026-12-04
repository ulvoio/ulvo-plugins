package main

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// dns/present, dns/cleanup (M8, M10) and certificates/sign (M7).

// apiToSDK turns an error of the API into a protocol error. The text has
// passed the printable filter and holds no token.
func (p *plugin) apiToSDK(err error) error {
	var se *sdk.Error
	if errors.As(err, &se) {
		return err
	}
	msg := clean(err.Error(), p.token)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status != 429 && ae.Status < 500 {
		return sdk.Errorf(sdk.CodeFailed, "%s", msg)
	}
	return sdk.Errorf(sdk.CodeUnavailable, "%s", msg)
}

// zoneFor is the zone of the token that holds name, looking again at the
// zone list once when there is none.
func (p *plugin) zoneFor(ctx context.Context, name string) (*zone, error) {
	for _, fresh := range []bool{false, true} {
		zones, err := p.tokenZones(ctx, fresh)
		if err != nil {
			return nil, p.zonesFault(err)
		}
		if z, _ := zoneOf(lower(name), zones); z != nil {
			return z, nil
		}
	}
	return nil, sdk.Errorf(sdk.CodeNotApplicable, "no zone of this token contains this name")
}

func (p *plugin) zonesFault(err error) error {
	if forbidden(err) {
		return sdk.Errorf(sdk.CodeFailed, "the token cannot list zones: it needs the permission %s", permZone)
	}
	return p.apiToSDK(err)
}

// challengeOK is M10 on the plugin's side: the record's name is the
// challenge name of the host, nothing else.
func challengeOK(c sdk.DNSChallenge) error {
	if lower(c.FQDN) != sdk.ChallengePrefix+baseName(lower(c.Host)) {
		return sdk.Errorf(sdk.CodeInvalid, "fqdn is not the challenge name of the host")
	}
	return nil
}

func sameValue(a, b string) bool { return strings.Trim(a, `"`) == strings.Trim(b, `"`) }

// txtRecords lists the TXT records of one name.
func (p *plugin) txtRecords(ctx context.Context, z *zone, fqdn string) ([]dnsRecord, error) {
	recs, err := p.api.records(ctx, z.ID, url.Values{"name": {fqdn}, "type": {"TXT"}})
	if err != nil {
		if forbidden(err) {
			p.denyDNS = true
			return nil, sdk.Errorf(sdk.CodeFailed, "the token lacks the permission %s for this zone", permDNS)
		}
		return nil, p.apiToSDK(err)
	}
	var out []dnsRecord
	for _, r := range recs { // the filter may match a part of a name
		if r.Type == "TXT" && strings.EqualFold(r.Name, fqdn) {
			out = append(out, r)
		}
	}
	return out, nil
}

// Present makes the TXT record and returns when the value is seen through the
// resolver.
func (p *plugin) Present(ctx context.Context, c sdk.DNSChallenge) error {
	if err := challengeOK(c); err != nil {
		return err
	}
	if err := p.makeTXT(ctx, c); err != nil {
		return err
	}
	return p.waitVisible(ctx, c)
}

func (p *plugin) makeTXT(ctx context.Context, c sdk.DNSChallenge) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.api == nil {
		return sdk.Errorf(sdk.CodeUnavailable, "no token in this run: connect again")
	}
	z, err := p.zoneFor(ctx, c.FQDN)
	if err != nil {
		return err
	}
	have, err := p.txtRecords(ctx, z, c.FQDN)
	if err != nil {
		return err
	}
	for _, r := range have {
		if sameValue(r.Content, c.Value) {
			return nil // a repeat
		}
	}
	if err := p.api.createTXT(ctx, z.ID, c.FQDN, c.Value, p.recordMark()); err != nil {
		if forbidden(err) {
			p.denyDNS = true
			return sdk.Errorf(sdk.CodeFailed, "the token lacks the permission %s for this zone", permDNS)
		}
		if !isCode(err, 81058) { // the same record made meanwhile is fine
			return p.apiToSDK(err)
		}
	}
	return nil
}

// waitVisible asks the resolver only after the record exists, so that no
// negative answer is cached: at once, then every dnsPoll for dnsWait, then
// once more after dnsGrace. The time is counted, not read, so a test can
// replace the waits.
func (p *plugin) waitVisible(ctx context.Context, c sdk.DNSChallenge) error {
	parent := ctx
	ctx, stop := context.WithTimeout(parent, p.opts.dnsLimit)
	defer stop()
	notYet := func(err error) error {
		if parent.Err() == nil && ctx.Err() != nil {
			return sdk.Errorf(sdk.CodeFailed, "the TXT record %s is made but not visible yet", c.FQDN)
		}
		return err
	}
	seen := func() bool {
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		vals, err := p.opts.lookupTXT(lctx, c.FQDN)
		if err != nil && len(vals) == 0 {
			return false
		}
		for _, v := range vals {
			if sameValue(v, c.Value) {
				return true
			}
		}
		return false
	}
	if seen() {
		return nil
	}
	for waited := time.Duration(0); waited < p.opts.dnsWait; waited += p.opts.dnsPoll {
		if err := p.opts.dnsSleep(ctx, p.opts.dnsPoll); err != nil {
			return notYet(sdk.Errorf(sdk.CodeUnavailable, "stopped while waiting for the record to be visible"))
		}
		if seen() {
			return nil
		}
	}
	if err := p.opts.dnsSleep(ctx, p.opts.dnsGrace); err != nil {
		return notYet(sdk.Errorf(sdk.CodeUnavailable, "stopped while waiting for the record to be visible"))
	}
	if seen() {
		return nil
	}
	return sdk.Errorf(sdk.CodeFailed, "the TXT record %s is made but not visible yet", c.FQDN)
}

// Cleanup deletes only a TXT record of this connection with that name and
// that exact value, and succeeds when there is none.
func (p *plugin) Cleanup(ctx context.Context, c sdk.DNSChallenge) error {
	if err := challengeOK(c); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.api == nil {
		return sdk.Errorf(sdk.CodeUnavailable, "no token in this run: connect again")
	}
	z, err := p.zoneFor(ctx, c.FQDN)
	if sdk.IsCode(err, sdk.CodeNotApplicable) {
		return nil
	}
	if err != nil {
		return err
	}
	have, err := p.txtRecords(ctx, z, c.FQDN)
	if err != nil {
		return err
	}
	for _, r := range have {
		if !p.oursTXT(r) || !sameValue(r.Content, c.Value) {
			continue
		}
		if err := p.api.deleteRecord(ctx, z.ID, r.ID); err != nil && !isStatus(err, 404) {
			return p.apiToSDK(err)
		}
	}
	return nil
}

// Sign asks Cloudflare's Origin CA for a certificate of one host (M7).
func (p *plugin) Sign(ctx context.Context, r sdk.SignRequest) (sdk.SignResponse, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.api == nil {
		return sdk.SignResponse{}, sdk.Errorf(sdk.CodeUnavailable, "no token in this run: connect again")
	}
	if _, err := p.zoneFor(ctx, baseName(r.Host)); err != nil {
		return sdk.SignResponse{}, err
	}
	cert, err := p.api.originCertificate(ctx, lower(r.Host), r.CSRPEM)
	if err != nil {
		if forbidden(err) {
			p.denySign = true
			return sdk.SignResponse{}, sdk.Errorf(sdk.CodeFailed, "the token lacks %s", permSSLEdit)
		}
		return sdk.SignResponse{}, p.apiToSDK(err)
	}
	p.denySign, p.signed = false, true
	return sdk.SignResponse{ChainPEM: cert}, nil
}
