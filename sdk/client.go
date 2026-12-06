package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"time"

	"github.com/ulvoio/ulvo-plugins/internal/h1"
)

// defaultCallTimeout bounds a Client call whose context has no earlier
// deadline.
const defaultCallTimeout = 30 * time.Second

var keyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// validKey reports whether s is a valid key of the key-value store or name
// of a firewall set (sections 6.6 and 6.7).
func validKey(s string) bool { return keyPattern.MatchString(s) }

// Client calls the plugin API of the core over core.sock. A plugin gets its
// Client from ClientFrom(ctx) inside a handler. It is safe for concurrent
// use. When the context of a call carries a request id (inside a hook
// handler it does), the call sends it back in Ulvo-Request-Id.
type Client struct {
	h1      *h1.Client
	timeout time.Duration
	red     *redactor
}

// newClient returns a Client for the Unix socket at path.
func newClient(socketPath string) *Client {
	return &Client{
		h1: &h1.Client{Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		}},
		timeout: defaultCallTimeout,
		red:     &redactor{},
	}
}

// coreClient returns a Client for core.sock in dir.
func coreClient(dir string) *Client { return newClient(filepath.Join(dir, CoreSocket)) }

// ClientFor returns a Client for the plugin directory dir, for code that
// runs outside a hook handler (a proxy adapter's flush loop, tests). Inside a
// handler use ClientFrom(ctx). Close it when done.
func ClientFor(dir string) *Client { return coreClient(dir) }

// Close releases the Client. It keeps no connection between calls, so there
// is nothing to release; the method stays for callers that defer it.
func (c *Client) Close() {}

// hello performs the handshake (section 4). The runtime calls it once.
func (c *Client) hello(ctx context.Context, req HelloRequest) (HelloResponse, error) {
	var out HelloResponse
	err := c.do(ctx, h1.MethodPost, "/hello", req, &out)
	c.red.learn(out.Config)
	return out, err
}

// SetStatus reports health to the user (PUT /status). The message loses
// configured secret values and is cut to one line of at most 200 characters.
func (c *Client) SetStatus(ctx context.Context, state, message string) error {
	message = truncate(oneLine(c.red.apply(message)), MaxStatusMessage)
	return c.do(ctx, h1.MethodPut, "/status", Status{State: state, Message: message}, nil)
}

// Config reads the configuration again (GET /config).
func (c *Client) Config(ctx context.Context) (ConfigResponse, error) {
	var out ConfigResponse
	err := c.do(ctx, h1.MethodGet, "/config", nil, &out)
	c.red.learn(out.Config)
	return out, err
}

// Domains lists the domains of all deployed services (GET /domains).
func (c *Client) Domains(ctx context.Context) ([]Domain, error) {
	var out DomainsResponse
	err := c.do(ctx, h1.MethodGet, "/domains", nil, &out)
	return out.Domains, err
}

// PutIngressPolicy sets the plugin's ingress policy (PUT /ingress-policy).
func (c *Client) PutIngressPolicy(ctx context.Context, p IngressPolicy) error {
	return c.do(ctx, h1.MethodPut, "/ingress-policy", p, nil)
}

// DeleteIngressPolicy removes the plugin's ingress policy.
func (c *Client) DeleteIngressPolicy(ctx context.Context) error {
	return c.do(ctx, h1.MethodDelete, "/ingress-policy", nil, nil)
}

// NewClientCertificate asks for a client certificate from the Ulvo internal
// CA (POST /client-certificates). The answer holds a private key: do not log
// it.
func (c *Client) NewClientCertificate(ctx context.Context, req ClientCertificateRequest) (ClientCertificate, error) {
	var out ClientCertificate
	err := c.do(ctx, h1.MethodPost, "/client-certificates", req, &out)
	return out, err
}

// PutFirewallSources stores a named set of source addresses.
func (c *Client) PutFirewallSources(ctx context.Context, name string, s FirewallSources) error {
	if !validKey(name) {
		return Errorf(CodeInvalid, "invalid firewall set name")
	}
	return c.do(ctx, h1.MethodPut, "/firewall-sources/"+url.PathEscape(name), s, nil)
}

// DeleteFirewallSources removes a named set.
func (c *Client) DeleteFirewallSources(ctx context.Context, name string) error {
	if !validKey(name) {
		return Errorf(CodeInvalid, "invalid firewall set name")
	}
	return c.do(ctx, h1.MethodDelete, "/firewall-sources/"+url.PathEscape(name), nil, nil)
}

// GetState returns the JSON value stored under key; not_found when absent.
func (c *Client) GetState(ctx context.Context, key string) (json.RawMessage, error) {
	if !validKey(key) {
		return nil, Errorf(CodeInvalid, "invalid state key")
	}
	var out json.RawMessage
	if err := c.do(ctx, h1.MethodGet, "/state/"+url.PathEscape(key), nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// PutState stores value (any JSON-encodable value) under key.
func (c *Client) PutState(ctx context.Context, key string, value any) error {
	if !validKey(key) {
		return Errorf(CodeInvalid, "invalid state key")
	}
	return c.do(ctx, h1.MethodPut, "/state/"+url.PathEscape(key), value, nil)
}

// DeleteState removes key.
func (c *Client) DeleteState(ctx context.Context, key string) error {
	if !validKey(key) {
		return Errorf(CodeInvalid, "invalid state key")
	}
	return c.do(ctx, h1.MethodDelete, "/state/"+url.PathEscape(key), nil, nil)
}

// ListState lists the keys of the key-value store.
func (c *Client) ListState(ctx context.Context) ([]string, error) {
	var out stateKeys
	err := c.do(ctx, h1.MethodGet, "/state", nil, &out)
	return out.Keys, err
}

// do sends one request. A non-2xx answer becomes an *Error. in is marshalled
// as the JSON body (nil: no body); out receives a non-empty 2xx body.
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var raw []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("sdk: encode request: %w", err)
		}
		raw = b
	}
	return c.doBody(ctx, method, path, "application/json", raw, out)
}

// doBody is do with a body that is already encoded (nil: no body).
func (c *Client) doBody(ctx context.Context, method, path, contentType string, raw []byte, out any) error {
	if raw != nil && len(raw) > MaxBodyBytes {
		return Errorf(CodeInvalid, "request body larger than 1 MiB")
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	hdr := [][2]string{{"Accept", "application/json"}}
	if raw != nil {
		hdr = append(hdr, [2]string{"Content-Type", contentType})
	}
	if id := RequestID(ctx); id != "" {
		hdr = append(hdr, [2]string{HeaderRequestID, id})
	}
	target := PluginAPIPrefix + path
	resp, err := c.h1.Do(ctx, method, target, hdr, raw, MaxBodyBytes)
	if err != nil {
		if errors.Is(err, h1.ErrTooLarge) {
			return errors.New("sdk: answer larger than 1 MiB")
		}
		return fmt.Errorf("sdk: %s %s: %w", method, target, err)
	}
	data := resp.Body
	if resp.Status < 200 || resp.Status > 299 {
		return decodeError(resp.Status, data)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("sdk: decode answer: %w", err)
		}
	}
	return nil
}

// ProxyWake asks the core to start a replica of the route id and answers
// when it runs or when the core gives up. A 200 answer, and the 503 and 504
// answers of the wake contract, come back decoded with a nil error: the
// caller reads Ready and Reason. Any other answer is an error.
func (c *Client) ProxyWake(ctx context.Context, id string) (ProxyWakeAnswer, error) {
	raw, err := json.Marshal(ProxyWakeRequest{ID: id})
	if err != nil {
		return ProxyWakeAnswer{}, fmt.Errorf("sdk: encode request: %w", err)
	}
	// The wait is the caller's (wake_seconds + 2 s may be over the default
	// bound of a call): the caller's own deadline stands when it has one.
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	hdr := [][2]string{{"Accept", "application/json"}, {"Content-Type", "application/json"}}
	if rid := RequestID(ctx); rid != "" {
		hdr = append(hdr, [2]string{HeaderRequestID, rid})
	}
	resp, err := c.h1.Do(ctx, h1.MethodPost, PathWake, hdr, raw, MaxBodyBytes)
	if err != nil {
		if errors.Is(err, h1.ErrTooLarge) {
			return ProxyWakeAnswer{}, errors.New("sdk: answer larger than 1 MiB")
		}
		return ProxyWakeAnswer{}, fmt.Errorf("sdk: POST %s: %w", PathWake, err)
	}
	switch resp.Status {
	case 200, 503, 504:
		var out ProxyWakeAnswer
		if err := json.Unmarshal(resp.Body, &out); err != nil {
			return ProxyWakeAnswer{}, fmt.Errorf("sdk: decode answer: %w", err)
		}
		return out, nil
	}
	return ProxyWakeAnswer{}, decodeError(resp.Status, resp.Body)
}
