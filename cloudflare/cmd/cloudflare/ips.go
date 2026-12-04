package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

const (
	ipsBodyLimit = 64 << 10
	ipsEvery     = time.Hour
	builtinDate  = "2026-12-04"
)

// builtinRanges are Cloudflare's published address ranges as of builtinDate
// (https://www.cloudflare.com/ips-v4 and /ips-v6): 15 IPv4 and 7 IPv6. They
// answer until the plugin has read the list itself.
var builtinRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// ipList is the last good list of Cloudflare's addresses, in memory. It has
// its own lock: the hourly read runs beside the hooks.
type ipList struct {
	mu     sync.Mutex
	list   []string // nil until a read succeeded
	readAt time.Time
	reason string // why the last read failed, "" after a good one
	client *apiClient
	cancel context.CancelFunc
	done   chan struct{}
}

// sources is the list to answer with: the last good one, else the built-in.
func (l *ipList) sources() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.list != nil {
		return append([]string(nil), l.list...)
	}
	return append([]string(nil), builtinRanges...)
}

// refreshIPs reads the list once and keeps it, or keeps what is there and
// remembers the reason.
func (p *plugin) refreshIPs(ctx context.Context) {
	l := &p.ips
	l.mu.Lock()
	if l.client == nil {
		l.client = newAPIClient(p.opts.apiBase, "", p.opts.allowPrivate)
	}
	c := l.client
	l.mu.Unlock()
	list, err := c.publicIPs(ctx)
	l.mu.Lock()
	defer l.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil { // a read cut short by the stop is not a failure
			l.reason = clean(err.Error())
		}
		return
	}
	l.list, l.readAt, l.reason = list, time.Now(), ""
}

// startIPs reads the list at once, off the caller's path, and then every
// hour, until stopIPs.
func (p *plugin) startIPs() {
	l := &p.ips
	l.mu.Lock()
	if l.cancel != nil {
		l.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel, l.done = cancel, make(chan struct{})
	done := l.done
	l.mu.Unlock()
	every := p.opts.ipsEvery
	if every <= 0 {
		every = ipsEvery
	}
	go func() {
		defer close(done)
		p.refreshIPs(ctx)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if ctx.Err() != nil { // both ready: the stop wins
					return
				}
				p.refreshIPs(ctx)
			}
		}
	}()
}

func (p *plugin) stopIPs() {
	l := &p.ips
	l.mu.Lock()
	cancel, done := l.cancel, l.done
	l.cancel = nil
	l.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
}

// ipsStatusLine reads the list again and says one line about it.
func (p *plugin) ipsStatusLine(ctx context.Context) string {
	p.refreshIPs(ctx)
	l := &p.ips
	l.mu.Lock()
	defer l.mu.Unlock()
	at := l.readAt.UTC().Format("15:04") + " UTC"
	if l.list != nil && l.reason == "" {
		return fmt.Sprintf("Cloudflare's addresses: %d ranges, read %s", len(l.list), at)
	}
	why := orNone(l.reason)
	if l.list != nil {
		return fmt.Sprintf("Cloudflare's addresses: %d ranges, read %s (the last read failed: %s)", len(l.list), at, why)
	}
	return fmt.Sprintf("Cloudflare's addresses: the built-in list of %s (Cloudflare's list could not be read: %s)", builtinDate, why)
}

// publicIPs reads GET /ips. It is public: no Authorization header goes with
// it. It uses the client's dialer, timeouts and redirect rule.
func (c *apiClient) publicIPs(ctx context.Context) ([]string, error) {
	if err := c.reserve(); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/ips", nil)
	if err != nil {
		return nil, c.clean(fmt.Errorf("cloudflare ips: %w", err))
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "podos-cloudflare")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, c.clean(fmt.Errorf("cloudflare ips: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare ips: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, ipsBodyLimit+1))
	if err != nil {
		return nil, c.clean(fmt.Errorf("cloudflare ips: reading the answer: %w", err))
	}
	if len(data) > ipsBodyLimit {
		return nil, errors.New("cloudflare ips: the answer is larger than 64 KiB")
	}
	var env struct {
		Success bool `json:"success"`
		Result  struct {
			V4 []string `json:"ipv4_cidrs"`
			V6 []string `json:"ipv6_cidrs"`
		} `json:"result"`
	}
	if err := json.Unmarshal(data, &env); err != nil || !env.Success {
		return nil, errors.New("cloudflare ips: the answer is not Cloudflare's list")
	}
	return checkRanges(append(env.Result.V4, env.Result.V6...))
}

// checkRanges accepts a list only when it has 1 to sdk.MaxSources entries
// and each one is a prefix; the entries are masked.
func checkRanges(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, errors.New("cloudflare ips: the list is empty")
	}
	if len(in) > sdk.MaxSources {
		return nil, fmt.Errorf("cloudflare ips: the list has more than %d entries", sdk.MaxSources)
	}
	out := make([]string, len(in))
	for i, s := range in {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, errors.New("cloudflare ips: an entry is not an address range")
		}
		out[i] = pfx.Masked().String()
	}
	return out, nil
}
