package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

type zone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

type tunnelInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	// DeletedAt is set by Cloudflare for a deleted tunnel.
	DeletedAt *string `json:"deleted_at,omitempty"`
}

type dnsRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	Comment string `json:"comment"`
}

func (c *apiClient) verifyToken(ctx context.Context, accountID string) error {
	err := c.verifyPath(ctx, "/user/tokens/verify")
	if err != nil && accountID != "" && (isStatus(err, 401) || isStatus(err, 403)) {
		// An account-owned token is verified through its account.
		if err2 := c.verifyPath(ctx, "/accounts/"+accountID+"/tokens/verify"); err2 == nil {
			err = nil
		}
	}
	c.verified.Store(err == nil)
	return err
}

func (c *apiClient) verifyPath(ctx context.Context, path string) error {
	env, err := c.call(ctx, "token verify", http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	var r struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(env.Result, &r) != nil || r.Status != "active" {
		return &apiError{Op: "token verify", Status: 200, Msg: "the token is not active"}
	}
	return nil
}

func (c *apiClient) zones(ctx context.Context) ([]zone, error) {
	var out []zone
	err := c.list(ctx, "list zones", "/zones", url.Values{"per_page": {"50"}}, func(raw json.RawMessage) error {
		var page []zone
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

func (c *apiClient) tunnels(ctx context.Context, account string, q url.Values) ([]tunnelInfo, error) {
	q.Set("is_deleted", "false")
	q.Set("per_page", "100")
	var out []tunnelInfo
	err := c.list(ctx, "list tunnels", "/accounts/"+account+"/cfd_tunnel", q, func(raw json.RawMessage) error {
		var page []tunnelInfo
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

func (c *apiClient) createTunnel(ctx context.Context, account, name string) (tunnelInfo, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return tunnelInfo{}, err
	}
	env, err := c.call(ctx, "create tunnel", http.MethodPost, "/accounts/"+account+"/cfd_tunnel", nil, map[string]string{
		"name": name, "config_src": "cloudflare", "tunnel_secret": base64.StdEncoding.EncodeToString(secret),
	})
	if err != nil {
		return tunnelInfo{}, err
	}
	var t tunnelInfo
	if err := json.Unmarshal(env.Result, &t); err != nil || t.ID == "" {
		return tunnelInfo{}, fmt.Errorf("cloudflare create tunnel: the answer has no tunnel")
	}
	return t, nil
}

func (c *apiClient) tunnelToken(ctx context.Context, account, id string) (string, error) {
	env, err := c.call(ctx, "tunnel token", http.MethodGet, "/accounts/"+account+"/cfd_tunnel/"+id+"/token", nil, nil)
	if err != nil {
		return "", err
	}
	var tok string
	if json.Unmarshal(env.Result, &tok) != nil || tok == "" {
		return "", fmt.Errorf("cloudflare tunnel token: the answer has no token")
	}
	return tok, nil
}

func (c *apiClient) tunnel(ctx context.Context, account, id string) (tunnelInfo, error) {
	env, err := c.call(ctx, "get tunnel", http.MethodGet, "/accounts/"+account+"/cfd_tunnel/"+id, nil, nil)
	if err != nil {
		return tunnelInfo{}, err
	}
	var t tunnelInfo
	err = json.Unmarshal(env.Result, &t)
	return t, err
}

// getConfig returns the "config" object of the tunnel's configuration.
func (c *apiClient) getConfig(ctx context.Context, account, id string) (map[string]any, error) {
	env, err := c.call(ctx, "get configuration", http.MethodGet, "/accounts/"+account+"/cfd_tunnel/"+id+"/configurations", nil, nil)
	if err != nil {
		return nil, err
	}
	var r struct {
		Config map[string]any `json:"config"`
	}
	if err := json.Unmarshal(env.Result, &r); err != nil {
		return nil, err
	}
	if r.Config == nil {
		r.Config = map[string]any{}
	}
	return r.Config, nil
}

func (c *apiClient) putConfig(ctx context.Context, account, id string, cfg map[string]any) error {
	_, err := c.call(ctx, "put configuration", http.MethodPut, "/accounts/"+account+"/cfd_tunnel/"+id+"/configurations", nil, map[string]any{"config": cfg})
	return err
}

func (c *apiClient) deleteConnections(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "clean up connections", http.MethodDelete, "/accounts/"+account+"/cfd_tunnel/"+id+"/connections", nil, nil)
	return err
}

func (c *apiClient) deleteTunnel(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "delete tunnel", http.MethodDelete, "/accounts/"+account+"/cfd_tunnel/"+id, nil, nil)
	return err
}

// records lists the records of a zone that match q (name, type, content,
// comment.startswith).
func (c *apiClient) records(ctx context.Context, zoneID string, q url.Values) ([]dnsRecord, error) {
	q.Set("per_page", "500")
	var out []dnsRecord
	err := c.list(ctx, "list records", "/zones/"+zoneID+"/dns_records", q, func(raw json.RawMessage) error {
		var page []dnsRecord
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

func (c *apiClient) createRecord(ctx context.Context, zoneID, name, content, comment string) error {
	_, err := c.call(ctx, "create record", http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, map[string]any{
		"type": "CNAME", "name": name, "content": content, "proxied": true, "ttl": 1, "comment": comment,
	})
	return err
}

func (c *apiClient) proxyRecord(ctx context.Context, zoneID, id string) error {
	_, err := c.call(ctx, "update record", http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+id, nil, map[string]any{"proxied": true})
	return err
}

func (c *apiClient) deleteRecord(ctx context.Context, zoneID, id string) error {
	_, err := c.call(ctx, "delete record", http.MethodDelete, "/zones/"+zoneID+"/dns_records/"+id, nil, nil)
	return err
}

// permissionName is the words for a missing permission, by what failed.
const (
	permDNS    = "Zone, DNS, Edit"
	permTunnel = "Account, Cloudflare Tunnel, Edit"
	permZone   = "Zone, Zone, Read"
)

func lower(s string) string { return strings.ToLower(s) }

// The records of the tunnel-off mode (14b): an A record that points at the
// server's address, and the TXT records of DNS-01.

func (c *apiClient) createA(ctx context.Context, zoneID, name, address, comment string, proxied bool) error {
	_, err := c.call(ctx, "create record", http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, map[string]any{
		"type": "A", "name": name, "content": address, "proxied": proxied, "ttl": 1, "comment": comment,
	})
	return err
}

// moveRecord changes content and comment in one call. It never sends
// "proxied": a record turned grey in the dashboard stays grey.
func (c *apiClient) moveRecord(ctx context.Context, zoneID, id, content, comment string) error {
	_, err := c.call(ctx, "update record", http.MethodPatch, "/zones/"+zoneID+"/dns_records/"+id, nil, map[string]any{
		"content": content, "comment": comment,
	})
	return err
}

func (c *apiClient) createTXT(ctx context.Context, zoneID, name, value, comment string) error {
	_, err := c.call(ctx, "create record", http.MethodPost, "/zones/"+zoneID+"/dns_records", nil, map[string]any{
		"type": "TXT", "name": name, "content": value, "ttl": 60, "comment": comment,
	})
	return err
}

// zoneSSL reads the zone's SSL/TLS mode: off, flexible, full or strict.
func (c *apiClient) zoneSSL(ctx context.Context, zoneID string) (string, error) {
	env, err := c.call(ctx, "read SSL/TLS mode", http.MethodGet, "/zones/"+zoneID+"/settings/ssl", nil, nil)
	if err != nil {
		return "", err
	}
	var r struct {
		Value string `json:"value"`
	}
	if json.Unmarshal(env.Result, &r) != nil || r.Value == "" {
		return "", fmt.Errorf("cloudflare read SSL/TLS mode: the answer has no mode")
	}
	return strings.ToLower(r.Value), nil
}

// originCertificate asks Cloudflare's Origin CA to sign the request for one
// host and returns the certificate in PEM.
func (c *apiClient) originCertificate(ctx context.Context, host, csrPEM string) (string, error) {
	env, err := c.call(ctx, "sign origin certificate", http.MethodPost, "/certificates", nil, map[string]any{
		"hostnames": []string{host}, "requested_validity": 90, "request_type": "origin-ecc", "csr": csrPEM,
	})
	if err != nil {
		return "", err
	}
	var r struct {
		Certificate string `json:"certificate"`
	}
	if json.Unmarshal(env.Result, &r) != nil || !strings.Contains(r.Certificate, "BEGIN CERTIFICATE") {
		return "", fmt.Errorf("cloudflare sign origin certificate: the answer has no certificate")
	}
	return r.Certificate, nil
}

const (
	permSSLEdit      = "SSL and Certificates, Edit"
	permSettingsRead = "Zone Settings, Read"
)
