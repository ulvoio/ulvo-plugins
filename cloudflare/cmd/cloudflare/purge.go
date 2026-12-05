package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 14f: the cache cleared by host name (design note
// stage-14f-cache-purge.md); the hook cache/purge (sdk.CacheProvider). The
// seams that call this file are in plugin.go and actions.go.
//
// The plugin has no code that sends purge_everything, a prefix, a file or a
// tag (F6): the one body it builds is {"hosts": [...]}, and it makes no object
// in the account (F8).

const (
	// purgeBudget keeps one purge inside the core's 30 s hook limit, also when
	// Cloudflare answers 429 and the client waits to try again.
	purgeBudget = 25 * time.Second

	purgeLimitText = "the purge limit of the Cloudflare plan was reached; run ulvo cloudflare purge later"
	purgeDeniedMsg = "the token lacks Zone, Cache Purge, Purge"
)

// errPurgeLimited is what the client's back-off returns while a purge runs: the
// 429 is not waited out (see Purge).
var errPurgeLimited = errors.New("cloudflare answered 429")

// withoutRetry makes the client's back-off fail with err at once, so that a
// 429 is not retried; the returned function puts the wait back. The caller
// holds p.mu, which serialises every use of the client's back-off.
func (c *apiClient) withoutRetry(err error) (restore func()) {
	saved := c.sleep
	c.sleep = func(context.Context, time.Duration) error { return err }
	return func() { c.sleep = saved }
}

// purgeStatus is what the status action says about the purge. It is kept
// beside the plugin (one plugin per process) under its own lock.
type purgeStatus struct {
	mu      sync.Mutex
	denied  bool
	limited bool
	lastOK  time.Time
}

var purgeStatuses sync.Map // *plugin -> *purgeStatus

func statusOf(p *plugin) *purgeStatus {
	v, _ := purgeStatuses.LoadOrStore(p, &purgeStatus{})
	return v.(*purgeStatus)
}

// Purge clears Cloudflare's cache of r.Hosts: per zone of the token one
// POST /zones/{id}/purge_cache with {"hosts": [...]}; never purge_everything,
// a prefix or a tag (F6). It takes p.mu.
func (p *plugin) Purge(ctx context.Context, r sdk.PurgeRequest) (sdk.PurgeResponse, error) {
	if len(r.Hosts) > sdk.MaxPurgeHosts {
		return sdk.PurgeResponse{}, sdk.Errorf(sdk.CodeInvalid, "more than %d hosts", sdk.MaxPurgeHosts)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.api != nil {
		// No 429 is waited out while p.mu is held (up to 25 s of every other
		// hook): the call answers "limited" and the core tries again later.
		defer p.api.withoutRetry(errPurgeLimited)()
	}
	ctx, cancel := context.WithTimeout(ctx, purgeBudget)
	defer cancel()
	out := sdk.PurgeResponse{Hosts: make([]sdk.PurgeAnswer, 0, len(r.Hosts))}
	answer := func(host, state, why string) {
		out.Hosts = append(out.Hosts, sdk.PurgeAnswer{Host: host, State: state, Error: why})
	}
	if p.api == nil {
		for _, h := range r.Hosts {
			answer(h, sdk.PurgeFailed, "this run has no token: connect again")
		}
		return out, nil
	}
	groups, order, outside, err := p.purgeGroups(ctx, r.Hosts)
	if err != nil {
		why := clean(p.zonesFault(err).Error(), p.token)
		for _, h := range r.Hosts {
			answer(h, sdk.PurgeFailed, why)
		}
		return out, nil
	}
	for _, h := range outside {
		answer(h.asked, sdk.PurgeSkipped, h.why)
	}
	for _, zid := range order {
		g := groups[zid]
		names := make([]string, len(g))
		for i, h := range g {
			names[i] = h.name
		}
		state, why := sdk.PurgePurged, ""
		if err := p.purgeZone(ctx, zid, names); err != nil {
			state, why = sdk.PurgeFailed, p.purgeFault(err)
		} else {
			p.notePurge(true, false, false)
		}
		for _, h := range g {
			answer(h.asked, state, why)
		}
	}
	return out, nil
}

type purgeHost struct{ asked, name, why string }

// purgeGroups sorts the hosts by the zone of the token that holds them: the
// zone list is read again once when a host is outside it (a zone added
// later). A wildcard and a host outside every zone are skipped.
func (p *plugin) purgeGroups(ctx context.Context, hosts []string) (groups map[string][]purgeHost, order []string, outside []purgeHost, err error) {
	for _, fresh := range []bool{false, true} {
		zones, zerr := p.tokenZones(ctx, fresh)
		if zerr != nil {
			return nil, nil, nil, zerr
		}
		groups, order, outside = map[string][]purgeHost{}, nil, nil
		for _, h := range hosts {
			name := lower(h)
			if strings.Contains(name, "*") {
				outside = append(outside, purgeHost{asked: h, why: "a wildcard name is not cleared by host name"})
				continue
			}
			if !validHost(name) {
				outside = append(outside, purgeHost{asked: h, why: "not a valid host name"})
				continue
			}
			z, _ := zoneOf(name, zones)
			if z == nil {
				outside = append(outside, purgeHost{asked: h, name: name, why: "the name is outside the zones of this token"})
				continue
			}
			if _, ok := groups[z.ID]; !ok {
				order = append(order, z.ID)
			}
			groups[z.ID] = append(groups[z.ID], purgeHost{asked: h, name: name})
		}
		if len(outside) == 0 || fresh {
			break
		}
	}
	return groups, order, outside, nil
}

// purgeZone is the one call: the hosts of one zone, by name.
func (p *plugin) purgeZone(ctx context.Context, zoneID string, hosts []string) error {
	_, err := p.api.call(ctx, "purge cache", http.MethodPost, "/zones/"+zoneID+"/purge_cache", nil, map[string][]string{"hosts": hosts})
	return err
}

// purgeFault is the sentence of a failed call, free of the token.
func (p *plugin) purgeFault(err error) string {
	var ae *apiError
	switch {
	case forbidden(err):
		p.notePurge(false, true, false)
		return purgeDeniedMsg
	case errors.Is(err, errPurgeLimited), errors.As(err, &ae) && (ae.Status == http.StatusTooManyRequests || ae.Code == 1134):
		p.notePurge(false, false, true)
		return purgeLimitText
	}
	return clean(err.Error(), p.token)
}

func (p *plugin) notePurge(ok, denied, limited bool) {
	s := statusOf(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok {
		s.denied, s.limited, s.lastOK = false, false, time.Now()
		return
	}
	s.denied, s.limited = denied, limited
}

// statusPurge writes the purge's line of the action status (the permission).
func (p *plugin) statusPurge(out sdk.LineWriter) {
	s := statusOf(p)
	s.mu.Lock()
	denied, limited, ok := s.denied, s.limited, s.lastOK
	s.mu.Unlock()
	switch {
	case denied:
		_ = p.say(out, "permission missing: %s (the last cache purge was refused)", permCachePurge)
	case limited:
		_ = p.say(out, "the last cache purge hit the purge limit of the plan")
	case !ok.IsZero():
		_ = p.say(out, "%s: works (the cache was cleared at %s UTC)", permCachePurge, ok.UTC().Format("2006-01-02 15:04"))
	default:
		_ = p.say(out, "%s: not used yet (the first purge shows whether the token has it)", permCachePurge)
	}
}
