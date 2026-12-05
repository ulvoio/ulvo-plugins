package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	defaultAPIBase   = "https://api.cloudflare.com/client/v4"
	maxResponseBytes = 4 << 20
	callTimeout      = 20 * time.Second
	maxRetries429    = 3
	maxRetryWait     = 30 * time.Second
	// The window guard: Cloudflare allows 1,200 calls in 5 minutes. The plugin
	// aims at under 60 at rest and refuses to go over 600 in any case.
	callWindow    = 5 * time.Minute
	maxWindowCall = 600
)

// apiError is an answer of Cloudflare's API that was not a success. Its text
// has passed the printable filter; it never holds a header or the token.
type apiError struct {
	Op     string
	Status int
	Code   int
	Msg    string
	// perm is set by the client when a 401 is a missing permission and not an
	// invalid token (see forbidden).
	perm bool
}

func (e *apiError) Error() string {
	s := fmt.Sprintf("cloudflare %s: HTTP %d", e.Op, e.Status)
	if e.Code != 0 {
		s += fmt.Sprintf(", code %d", e.Code)
	}
	if e.Msg != "" {
		s += ": " + e.Msg
	}
	return clip(s, 300)
}

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == status
}

func isAPIError(err error) bool {
	var ae *apiError
	return errors.As(err, &ae)
}

func isCode(err error, code int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Code == code
}

// forbidden is a missing permission (or a token that is not valid for it).
// Cloudflare answers some calls without the permission (the cache purge) with
// HTTP 401, code 10000, not 403. What decides that a 401 is a missing
// permission and not a bad token: the call is not the token's own check, and
// either the answer carries code 10000 or this process has verified the token
// as valid already (apiClient.verified). The check's own 401 stays an invalid
// token (connect says so).
func forbidden(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && (ae.Status == 403 || ae.perm)
}

// apiClient is the plugin's one connection to Cloudflare's API. The token is
// kept in this struct only; it goes into the Authorization header of a
// request and nowhere else.
type apiClient struct {
	base  string
	token string
	hc    *http.Client
	// sleep waits for a back-off; tests replace it.
	sleep func(ctx context.Context, d time.Duration) error
	now   func() time.Time

	// verified is set when the token passed its check in this process.
	verified atomic.Bool

	mu    sync.Mutex
	times []time.Time
	total int
}

// newAPIClient makes a client. allowPrivate is only for tests that talk to a
// fake on loopback; the product never sets it (R11).
func newAPIClient(base, token string, allowPrivate bool) *apiClient {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		// Control sees the address after name resolution, so a name that
		// answers with a private address is refused (R11).
		Control: func(_, address string, _ syscall.RawConn) error {
			if allowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip, err := netip.ParseAddr(host)
			if err != nil || blockedAddr(ip) {
				return errors.New("refused: the answer is from a private address")
			}
			return nil
		},
	}
	tr := &http.Transport{
		Proxy: nil, DialContext: d.DialContext, TLSHandshakeTimeout: 10 * time.Second,
		ResponseHeaderTimeout: callTimeout, MaxIdleConns: 2, IdleConnTimeout: 30 * time.Second,
		DisableCompression: false,
	}
	return &apiClient{
		base: strings.TrimRight(base, "/"), token: token,
		hc: &http.Client{
			Transport: tr, Timeout: callTimeout,
			// An answer that redirects is never followed: the token would
			// go to the new address.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sleep: sleepCtx, now: time.Now,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// blockedAddr is an address the API must not answer from: private, loopback,
// link-local (the metadata address too), carrier-grade NAT, multicast and
// unspecified ones.
func blockedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || !ip.IsValid() {
		return true
	}
	return ip.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// Calls is the number of calls made so far (tests).
func (c *apiClient) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.total
}

func (c *apiClient) reserve() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	keep := c.times[:0]
	for _, t := range c.times {
		if now.Sub(t) < callWindow {
			keep = append(keep, t)
		}
	}
	c.times = keep
	if len(c.times) >= maxWindowCall {
		return errors.New("cloudflare: the call budget of 5 minutes is used up; trying again later")
	}
	c.times = append(c.times, now)
	c.total++
	return nil
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []envelopeError `json:"errors"`
	Result  json.RawMessage `json:"result"`
	Info    struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

type envelopeError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// call makes one request and returns the envelope of a success. op names the
// call in errors.
func (c *apiClient) call(ctx context.Context, op, method, path string, q url.Values, in any) (*envelope, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return nil, err
		}
	}
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	for attempt := 0; ; attempt++ {
		if err := c.reserve(); err != nil {
			return nil, err
		}
		env, retryAfter, err := c.once(ctx, op, method, u, body)
		if err == nil {
			return env, nil
		}
		if !isStatus(err, 429) || attempt >= maxRetries429 {
			return nil, err
		}
		if retryAfter <= 0 {
			retryAfter = time.Second << attempt
		}
		if serr := c.sleep(ctx, min(retryAfter, maxRetryWait)); serr != nil {
			return nil, serr
		}
	}
}

func (c *apiClient) once(ctx context.Context, op, method, u string, body []byte) (*envelope, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, 0, c.clean(fmt.Errorf("cloudflare %s: %w", op, err))
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ulvo-cloudflare")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error holds the URL only; the message still passes the filter.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, 0, c.clean(fmt.Errorf("cloudflare %s: %w", op, err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, 0, c.clean(fmt.Errorf("cloudflare %s: reading the answer: %w", op, err))
	}
	if len(data) > maxResponseBytes {
		return nil, 0, &apiError{Op: op, Status: resp.StatusCode, Msg: "the answer is larger than the limit"}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, 0, &apiError{Op: op, Status: resp.StatusCode, Msg: "the answer redirects, which is not followed"}
	}
	if resp.StatusCode == http.StatusNoContent && len(data) == 0 {
		return &envelope{Success: true}, 0, nil // the delete of a ruleset answers 204 with no body
	}
	var env envelope
	jerr := json.Unmarshal(data, &env)
	if resp.StatusCode/100 == 2 && jerr == nil && env.Success {
		return &env, 0, nil
	}
	ae := &apiError{Op: op, Status: resp.StatusCode}
	if jerr == nil && len(env.Errors) > 0 {
		ae.Code = env.Errors[0].Code
		ae.Msg = clean(env.Errors[0].Message, c.token)
	} else if jerr != nil {
		ae.Msg = "the answer is not Cloudflare's JSON"
	}
	ae.perm = resp.StatusCode == 401 && op != "token verify" && (ae.Code == 10000 || c.verified.Load())
	var wait time.Duration
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s >= 0 {
		wait = time.Duration(s) * time.Second
		if wait == 0 {
			wait = time.Millisecond
		}
	}
	return nil, wait, ae
}

// clean passes an error's text through the printable filter and removes the
// token from it.
func (c *apiClient) clean(err error) error {
	return errors.New(clean(err.Error(), c.token))
}

// clean makes text safe for a terminal, an event or an audit row: no
// control or non-printable characters, secrets removed, clipped to 300 bytes
// on a rune boundary.
func clean(s string, secrets ...string) string {
	for _, sec := range secrets {
		if len(sec) >= 4 {
			s = strings.ReplaceAll(s, sec, "[redacted]")
		}
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == utf8.RuneError, r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, r == 0x2028, r == 0x2029, r == 0x202e:
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return clip(strings.Join(strings.Fields(b.String()), " "), 300)
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// list reads every page of a list call, at most 20 pages.
func (c *apiClient) list(ctx context.Context, op, path string, q url.Values, each func(json.RawMessage) error) error {
	if q == nil {
		q = url.Values{}
	}
	for page := 1; page <= 20; page++ {
		q.Set("page", strconv.Itoa(page))
		env, err := c.call(ctx, op, http.MethodGet, path, q, nil)
		if err != nil {
			return err
		}
		if err := each(env.Result); err != nil {
			return err
		}
		if page >= env.Info.TotalPages {
			return nil
		}
	}
	return fmt.Errorf("more than 20 pages of records")
}
