package sdktest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/podos-org/podos-plugins/sdk"
)

// callTimeout bounds a hook call whose context has no earlier deadline.
const callTimeout = 30 * time.Second

// Hook calls send the Podos-Request-Id that sdk.WithRequestID put into the
// context; without one every call gets a fresh "test-N".

// RawResponse is an unparsed answer of a hook.
type RawResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

func (c *Core) hookClient() *http.Client {
	path := filepath.Join(c.dir, sdk.PluginSocket)
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Core) requestID(ctx context.Context) string {
	if id := sdk.RequestID(ctx); id != "" {
		return id
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	return fmt.Sprintf("test-%d", c.seq)
}

func (c *Core) newHookRequest(ctx context.Context, method, path string, header http.Header, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://plugin"+path, body)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if req.Header.Get(sdk.HeaderRequestID) == "" {
		req.Header.Set(sdk.HeaderRequestID, c.requestID(ctx))
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// Raw sends any request to the plugin's socket and returns the whole answer
// (at most 1 MiB + 1 byte of it). Use it for requests the typed methods
// cannot make: unknown fields, oversized or broken bodies, other paths.
func (c *Core) Raw(ctx context.Context, method, path string, header http.Header, body []byte) (*RawResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := c.newHookRequest(ctx, method, path, header, r)
	if err != nil {
		return nil, err
	}
	resp, err := c.hookClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, sdk.MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	return &RawResponse{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

// call sends a JSON hook request and decodes the answer. An error answer is
// returned as *sdk.Error and recorded in HookErrors.
func (c *Core) call(ctx context.Context, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	resp, err := c.Raw(ctx, method, sdk.HookPrefix+path, nil, body)
	if err != nil {
		return err
	}
	if len(resp.Body) > sdk.MaxBodyBytes {
		return errors.New("sdktest: the plugin answered more than 1 MiB")
	}
	if resp.Status < 200 || resp.Status > 299 {
		return c.recordError(resp)
	}
	if out != nil && len(bytes.TrimSpace(resp.Body)) > 0 {
		return json.Unmarshal(resp.Body, out)
	}
	return nil
}

func (c *Core) recordError(resp *RawResponse) error {
	var e *sdk.Error
	var body sdk.Error
	if json.Unmarshal(resp.Body, &body) == nil && body.Code != "" && statusOf(body.Code) == resp.Status {
		e = &body
	} else {
		// Not an error body of section 3, or a code that does not match the
		// status: report it as a violation of the plugin.
		e = &sdk.Error{Code: sdk.CodeFailed, Message: fmt.Sprintf("sdktest: the plugin answered HTTP %d with a body that is not a valid error: %.80q", resp.Status, resp.Body)}
	}
	c.mu.Lock()
	c.hookErrs = append(c.hookErrs, *e)
	c.mu.Unlock()
	return e
}

// Health calls GET /hook/v0/health.
func (c *Core) Health(ctx context.Context) error { return c.call(ctx, "GET", "/health", nil, nil) }

// ConfigChanged calls POST /hook/v0/config-changed.
func (c *Core) ConfigChanged(ctx context.Context, cfg map[string]any, version int) error {
	return c.call(ctx, "POST", "/config-changed",
		configAnswer{Config: cfg, SecretFields: c.opts.Manifest.secretFields(), ConfigVersion: version}, nil)
}

// Tick calls POST /hook/v0/tick.
func (c *Core) Tick(ctx context.Context) error {
	return c.call(ctx, "POST", "/tick", struct{}{}, nil)
}

// DNSPresent calls POST /hook/v0/dns/present.
func (c *Core) DNSPresent(ctx context.Context, ch sdk.DNSChallenge) error {
	return c.call(ctx, "POST", "/dns/present", ch, nil)
}

// DNSCleanup calls POST /hook/v0/dns/cleanup.
func (c *Core) DNSCleanup(ctx context.Context, ch sdk.DNSChallenge) error {
	return c.call(ctx, "POST", "/dns/cleanup", ch, nil)
}

// DNSConverge calls POST /hook/v0/dns/converge.
func (c *Core) DNSConverge(ctx context.Context, req sdk.ConvergeRequest) (sdk.ConvergeResponse, error) {
	var out sdk.ConvergeResponse
	err := c.call(ctx, "POST", "/dns/converge", req, &out)
	return out, err
}

// EdgeConverge calls POST /hook/v0/edge/converge (protocol 0.4).
func (c *Core) EdgeConverge(ctx context.Context, req sdk.EdgeRequest) (sdk.EdgeResponse, error) {
	var out sdk.EdgeResponse
	err := c.call(ctx, "POST", "/edge/converge", req, &out)
	return out, err
}

// Sign calls POST /hook/v0/certificates/sign.
func (c *Core) Sign(ctx context.Context, req sdk.SignRequest) (sdk.SignResponse, error) {
	var out sdk.SignResponse
	err := c.call(ctx, "POST", "/certificates/sign", req, &out)
	return out, err
}

// Action calls POST /hook/v0/action/NAME and reads the stream. It returns the
// output lines and, if the action ended with an error line, that *sdk.Error.
// A stream that ends with neither {"done": true} nor an error line is an
// error too.
func (c *Core) Action(ctx context.Context, name string, args map[string]string) ([]string, error) {
	lines, _, err := c.ActionResult(ctx, name, args)
	return lines, err
}

// ActionResult is Action that also returns the "set" map of the last line
// (protocol 0.4; nil when there is none).
func (c *Core) ActionResult(ctx context.Context, name string, args map[string]string) ([]string, map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	b, err := json.Marshal(sdk.ActionRequest{Action: name, Args: args})
	if err != nil {
		return nil, nil, err
	}
	req, err := c.newHookRequest(ctx, "POST", sdk.HookPrefix+"/action/"+name, nil, bytes.NewReader(b))
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.hookClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, sdk.MaxBodyBytes+1))
		return nil, nil, c.recordError(&RawResponse{Status: resp.StatusCode, Header: resp.Header, Body: data})
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/x-ndjson" {
		return nil, nil, fmt.Errorf("sdktest: a streamed answer must have Content-Type application/x-ndjson, got %q", ct)
	}
	var lines []string
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), sdk.MaxBodyBytes)
	for sc.Scan() {
		// sdk.ActionLine with Line a pointer, so that an empty line is kept.
		var l struct {
			sdk.ActionLine
			Line *string `json:"line"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return lines, nil, fmt.Errorf("sdktest: stream line is not JSON: %w", err)
		}
		switch {
		case l.Error != "":
			e := sdk.Error{Code: l.Code, Message: l.Error}
			c.mu.Lock()
			c.hookErrs = append(c.hookErrs, e)
			c.mu.Unlock()
			return lines, nil, &e
		case l.Done:
			return lines, l.Set, nil
		case l.Set != nil:
			return lines, nil, errors.New("sdktest: set without done")
		case l.Line != nil:
			lines = append(lines, *l.Line)
		}
	}
	if err := sc.Err(); err != nil {
		return lines, nil, err
	}
	return lines, nil, errors.New("sdktest: stream ended without done or error")
}
