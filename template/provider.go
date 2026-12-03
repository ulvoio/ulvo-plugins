package main

import (
	"context"
	"strings"
	"sync"

	"github.com/podos-org/podos-plugins/sdk"
)

// provider is an in-memory fake of a DNS provider. Replace it with a client
// of your real provider; keep the rules the methods follow:
//   - find the zone by asking the provider for its zones, not by cutting the
//     name;
//   - mark every record you create as owned by Podos (a comment or a tag at a
//     real provider) and change or delete only marked records;
//   - every method takes the context and stops when it is done.
type provider struct {
	mu    sync.Mutex
	zones []string
	recs  []record
	token string
	hang  bool  // test switch: calls block until their context is done
	fail  error // test switch: calls fail with this error
}

// errFromAPI shows how to turn the answer of a real provider into a protocol
// error. A rate limit is temporary: answer unavailable and say when to try
// again. Keep secrets out of the message: the core and the user see it.
func errFromAPI(status int, retryAfterSeconds int) error {
	switch {
	case status == 429:
		return &sdk.Error{
			Code:              sdk.CodeUnavailable,
			Message:           "the provider answered 429 (rate limit)",
			RetryAfterSeconds: retryAfterSeconds,
		}
	case status >= 500:
		return sdk.Errorf(sdk.CodeUnavailable, "the provider answered %d", status)
	case status == 401 || status == 403:
		return sdk.Errorf(sdk.CodeFailed, "the provider refused the credentials (HTTP %d)", status)
	case status >= 400:
		return sdk.Errorf(sdk.CodeFailed, "the provider answered %d", status)
	}
	return nil
}

type record struct {
	name, typ, value string
	owned            bool // the "owned by Podos" mark
}

func newProvider(zones ...string) *provider { return &provider{zones: zones} }

func (p *provider) setToken(t string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.token = t
}

// enter is the start of every provider call: it applies the test switch and
// checks the token, like a real API call would.
func (p *provider) enter(ctx context.Context) error {
	p.mu.Lock()
	hang, token, fail := p.hang, p.token, p.fail
	p.mu.Unlock()
	if hang {
		<-ctx.Done()
		return ctx.Err()
	}
	if fail != nil {
		return fail
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if token == "" {
		return sdk.Errorf(sdk.CodeUnavailable, "the provider is not configured yet")
	}
	return nil
}

func (p *provider) ping(ctx context.Context) error { return p.enter(ctx) }

func key(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// zoneFor returns the longest zone of the account that contains name.
func (p *provider) zoneFor(name string) (string, bool) {
	best, n := "", name
	n = key(n)
	for _, z := range p.zones {
		zk := key(z)
		if (n == zk || strings.HasSuffix(n, "."+zk)) && len(zk) > len(best) {
			best = zk
		}
	}
	return best, best != ""
}

func (p *provider) addTXT(ctx context.Context, fqdn, value string) error {
	if err := p.enter(ctx); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.zoneFor(fqdn); !ok {
		return sdk.Errorf(sdk.CodeNotApplicable, "no zone of this account contains %s", fqdn)
	}
	for _, r := range p.recs {
		if r.typ == "TXT" && key(r.name) == key(fqdn) && r.value == value {
			return nil // a repeat: already there
		}
	}
	p.recs = append(p.recs, record{name: fqdn, typ: "TXT", value: value, owned: true})
	return nil
}

func (p *provider) removeTXT(ctx context.Context, fqdn, value string) error {
	if err := p.enter(ctx); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recs = p.filter(func(r record) bool {
		return !(r.owned && r.typ == "TXT" && key(r.name) == key(fqdn) && r.value == value)
	})
	return nil
}

func (p *provider) filter(keep func(record) bool) []record {
	var out []record
	for _, r := range p.recs {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// snapshot, seed and setHang are for tests only.
func (p *provider) snapshot() []record {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]record(nil), p.recs...)
}

func (p *provider) seed(r record) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r.owned = false
	p.recs = append(p.recs, r)
}

func (p *provider) setFail(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = err
}

func (p *provider) setHang(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hang = on
}
