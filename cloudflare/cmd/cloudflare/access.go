package main

// Cloudflare's Access API, as far as the console needs it (round 14d). Every
// call lies under /accounts/{account_id}/access. The pages of the API
// reference each call was taken from are named at the call; what could not
// be confirmed there is marked UNCONFIRMED and is what the drill on the real
// account checks.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

const (
	permAccessApps   = "Account, Access: Apps and Policies, Edit"
	permAccessTokens = "Account, Access: Service Tokens, Edit"
	permAccessOrg    = "Account, Access: Organizations, Identity Providers, and Groups, Edit"

	dashboardURL = "https://one.dash.cloudflare.com"
	certsLimit   = 64 << 10
	maxAccessKey = 8 // equals sdk.MaxAccessKeys
)

// teamPattern is what a team's host must look like before the plugin
// fetches anything from it.
var teamPattern = regexp.MustCompile(`^[a-z0-9-]{1,63}\.cloudflareaccess\.com$`)

type accessOrg struct {
	Name       string `json:"name"`
	AuthDomain string `json:"auth_domain"`
}

type accessIdP struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

type accessPolicy struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Decision        string           `json:"decision"`
	Include         []map[string]any `json:"include"`
	SessionDuration string           `json:"session_duration"`
}

type accessApp struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type"`
	Domain          string   `json:"domain"`
	AUD             string   `json:"aud"`
	AutoRedirect    bool     `json:"auto_redirect_to_identity"`
	Service401      bool     `json:"service_auth_401_redirect"`
	AllowedIdPs     []string `json:"allowed_idps"`
	SessionDuration string   `json:"session_duration"`
	Policies        []struct {
		ID         string `json:"id"`
		Precedence int    `json:"precedence"`
	} `json:"policies"`
}

type serviceToken struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func accessPath(account, rest string) string { return "/accounts/" + account + "/access/" + rest }

// accessList reads every page of a list under /access.
func accessList[T any](ctx context.Context, c *apiClient, op, path string) ([]T, error) {
	var out []T
	err := c.list(ctx, op, path, url.Values{"per_page": {"100"}}, func(raw json.RawMessage) error {
		var page []T
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		out = append(out, page...)
		return nil
	})
	return out, err
}

func accessOne[T any](ctx context.Context, c *apiClient, op, method, path string, in any) (T, error) {
	var v T
	env, err := c.call(ctx, op, method, path, nil, in)
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(env.Result, &v); err != nil {
		return v, fmt.Errorf("cloudflare %s: the answer is not what was expected", op)
	}
	return v, nil
}

// organization: GET /accounts/{id}/access/organizations, result name and
// auth_domain.
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/organizations/methods/list/
// UNCONFIRMED: the status and code of the answer for an account that has no
// organization (the plugin takes 404, code 12130 or an empty auth_domain).
func (c *apiClient) accessOrganization(ctx context.Context, account string) (accessOrg, error) {
	return accessOne[accessOrg](ctx, c, "read organization", http.MethodGet, accessPath(account, "organizations"), nil)
}

// identity providers: GET and POST /accounts/{id}/access/identity_providers
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/identity_providers/methods/create/
// UNCONFIRMED: the list path and its fields (id, name, type); the create body
// is sent flat as {name, type: "onetimepin", config: {}}: the page shows it
// wrapped in "identity_provider", which is probably its schema notation; the
// config of onetimepin is not on the page.
func (c *apiClient) identityProviders(ctx context.Context, account string) ([]accessIdP, error) {
	return accessList[accessIdP](ctx, c, "list identity providers", accessPath(account, "identity_providers"))
}

func (c *apiClient) createOneTimePIN(ctx context.Context, account, name string) (accessIdP, error) {
	return accessOne[accessIdP](ctx, c, "create identity provider", http.MethodPost, accessPath(account, "identity_providers"),
		map[string]any{"name": name, "type": "onetimepin", "config": map[string]any{}})
}

// reusable policies: POST /accounts/{id}/access/policies, body name,
// decision (allow, deny, non_identity, bypass), include (items
// {"email":{"email":..}}, {"service_token":{"token_id":..}}, {"everyone":{}}),
// session_duration ("24h"); result.id.
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/policies/methods/create/
// UNCONFIRMED: list (GET), replace (PUT /policies/{id}) and delete (DELETE
// /policies/{id}) paths, taken by the same pattern; that the list returns
// session_duration, decision and include; whether a name filter exists (the
// plugin filters itself).
func (c *apiClient) accessPolicies(ctx context.Context, account string) ([]accessPolicy, error) {
	return accessList[accessPolicy](ctx, c, "list access policies", accessPath(account, "policies"))
}

func (c *apiClient) createAccessPolicy(ctx context.Context, account string, body map[string]any) (accessPolicy, error) {
	return accessOne[accessPolicy](ctx, c, "create access policy", http.MethodPost, accessPath(account, "policies"), body)
}

func (c *apiClient) updateAccessPolicy(ctx context.Context, account, id string, body map[string]any) error {
	_, err := c.call(ctx, "update access policy", http.MethodPut, accessPath(account, "policies/"+id), nil, body)
	return err
}

func (c *apiClient) deleteAccessPolicy(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "delete access policy", http.MethodDelete, accessPath(account, "policies/"+id), nil, nil)
	return err
}

// applications: POST /accounts/{id}/access/apps with type self_hosted, name,
// domain, destinations, policies (links {id, precedence}), allowed_idps,
// auto_redirect_to_identity, session_duration, service_auth_401_redirect.
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/applications/methods/create/
// UNCONFIRMED: the response's id and aud (the page was cut off before them);
// the value of a destination (sent as {"type":"public","uri":host});
// whether domain and destinations may be sent together (both are sent);
// list (GET /apps), replace (PUT /apps/{id}) and delete (DELETE /apps/{id});
// that a GET shows an application's policies as objects with id; whether
// session_duration of the application is accepted beside the policies'.
func (c *apiClient) accessApps(ctx context.Context, account string) ([]accessApp, error) {
	return accessList[accessApp](ctx, c, "list access applications", accessPath(account, "apps"))
}

func (c *apiClient) createAccessApp(ctx context.Context, account string, body map[string]any) (accessApp, error) {
	return accessOne[accessApp](ctx, c, "create access application", http.MethodPost, accessPath(account, "apps"), body)
}

func (c *apiClient) updateAccessApp(ctx context.Context, account, id string, body map[string]any) error {
	_, err := c.call(ctx, "update access application", http.MethodPut, accessPath(account, "apps/"+id), nil, body)
	return err
}

func (c *apiClient) deleteAccessApp(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "delete access application", http.MethodDelete, accessPath(account, "apps/"+id), nil, nil)
	return err
}

// service tokens: POST /accounts/{id}/access/service_tokens with name and
// duration ("8760h"); result id, client_id and, once, client_secret.
// https://developers.cloudflare.com/api/resources/zero_trust/subresources/access/subresources/service_tokens/methods/create/
// UNCONFIRMED: list (GET /service_tokens) and delete (DELETE
// /service_tokens/{id}); that the list shows client_id; the duration "8760h"
// (the page names 60m, forever and the default 8760h).
func (c *apiClient) serviceTokens(ctx context.Context, account string) ([]serviceToken, error) {
	return accessList[serviceToken](ctx, c, "list service tokens", accessPath(account, "service_tokens"))
}

func (c *apiClient) createServiceToken(ctx context.Context, account, name string) (serviceToken, error) {
	return accessOne[serviceToken](ctx, c, "create service token", http.MethodPost, accessPath(account, "service_tokens"),
		map[string]any{"name": name, "duration": "8760h"})
}

func (c *apiClient) deleteServiceToken(ctx context.Context, account, id string) error {
	_, err := c.call(ctx, "delete service token", http.MethodDelete, accessPath(account, "service_tokens/"+id), nil, nil)
	return err
}

// plainClient reads a public page of another host. It has no token field and
// sets no Authorization header: the API token cannot go to any host but the
// API's. It shares the hardening of the API client (no redirects, public
// addresses only, the timeouts).
type plainClient struct{ hc *http.Client }

func newPlainClient(allowPrivate bool) *plainClient {
	return &plainClient{hc: newAPIClient("", "", allowPrivate).hc}
}

func (c *plainClient) get(ctx context.Context, u string, limit int) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("access keys: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "podos-cloudflare")
	resp, err := c.hc.Do(req)
	if err != nil {
		if ue, ok := err.(*url.Error); ok {
			err = ue.Err
		}
		return nil, fmt.Errorf("access keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("access keys: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("access keys: reading the answer: %w", err)
	}
	if len(data) > limit {
		return nil, fmt.Errorf("access keys: the answer is larger than %d KiB", limit>>10)
	}
	return data, nil
}

// teamKeys reads https://<team>/cdn-cgi/access/certs (from the Access
// documentation, "Validate JWTs"; UNCONFIRMED here: the same page of the
// reference has no API entry) and keeps at most 8 RSA keys of alg RS256.
func (p *plugin) teamKeys(ctx context.Context, team string) ([]sdk.AccessKey, error) {
	u := "https://" + team + "/cdn-cgi/access/certs"
	if p.opts.certsURL != nil {
		u = p.opts.certsURL(team)
	}
	if p.certs == nil {
		p.certs = newPlainClient(p.opts.allowPrivate)
	}
	data, err := p.certs.get(ctx, u, certsLimit)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("access keys: the answer is not a key list")
	}
	var out []sdk.AccessKey
	seen := map[string]bool{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || (k.Alg != "" && k.Alg != "RS256") || k.Kid == "" || k.N == "" || k.E == "" ||
			len(k.Kid) > 128 || len(k.N) > 1024 || len(k.E) > 32 || seen[k.Kid] || strings.ContainsAny(k.Kid, " \r\n") {
			continue
		}
		seen[k.Kid] = true
		out = append(out, sdk.AccessKey{Kid: k.Kid, N: k.N, E: k.E})
		if len(out) == maxAccessKey {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("access keys: the answer has no usable RSA key")
	}
	return out, nil
}
