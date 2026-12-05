package fakecf

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func call(t *testing.T, f *Fake, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, f.URL()+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var env map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&env)
	return resp.StatusCode, env
}

func TestFakeLoginParts(t *testing.T) {
	f := New("tok")
	defer f.Close()
	f.SetAccessOrg("acme")
	acc := "/accounts/acct1/access/"
	// An include item of an unknown kind, or without its value, is refused;
	// email_domain is taken.
	if st, _ := call(t, f, "POST", acc+"policies", `{"name":"p","decision":"allow","include":[{"group":{"id":"x"}}]}`); st != 400 {
		t.Fatalf("unknown rule: %d", st)
	}
	if st, _ := call(t, f, "POST", acc+"policies", `{"name":"p","decision":"allow","include":[{"email_domain":{}}]}`); st != 400 {
		t.Fatalf("empty domain: %d", st)
	}
	st, env := call(t, f, "POST", acc+"policies", `{"name":"p","decision":"allow","include":[{"email_domain":{"domain":"example.org"}}]}`)
	if st != 200 {
		t.Fatalf("policy: %d %v", st, env)
	}
	pol := env["result"].(map[string]any)["id"].(string)
	// allowed_idps must name a provider that exists.
	app := `{"type":"self_hosted","name":"a","domain":"app.example.com","policies":[{"id":"` + pol + `","precedence":1}],"allowed_idps":["%s"]}`
	if st, _ := call(t, f, "POST", acc+"apps", strings.Replace(app, "%s", "nope", 1)); st != 400 {
		t.Fatalf("unknown provider: %d", st)
	}
	_, env = call(t, f, "POST", acc+"identity_providers", `{"name":"One-time PIN","type":"onetimepin","config":{}}`)
	idp := env["result"].(map[string]any)["id"].(string)
	st, env = call(t, f, "POST", acc+"apps", strings.Replace(app, "%s", idp, 1))
	if st != 200 {
		t.Fatalf("application: %d %v", st, env)
	}
	id := env["result"].(map[string]any)["id"].(string)
	// revoke_tokens: POST only, on an application that exists, recorded.
	if st, _ := call(t, f, "GET", acc+"apps/"+id+"/revoke_tokens", ""); st != 405 {
		t.Fatalf("GET revoke: %d", st)
	}
	if st, _ := call(t, f, "POST", acc+"apps/missing/revoke_tokens", ""); st != 404 {
		t.Fatalf("missing app: %d", st)
	}
	f.FailRevoke(true)
	if st, _ := call(t, f, "POST", acc+"apps/"+id+"/revoke_tokens", ""); st != 500 {
		t.Fatalf("failing revoke: %d", st)
	}
	f.FailRevoke(false)
	if st, _ := call(t, f, "POST", acc+"apps/"+id+"/revoke_tokens", ""); st != 200 || strings.Join(f.Revoked(), ",") != "a" {
		t.Fatalf("revoke: %d %v", st, f.Revoked())
	}
	// The permission and the fault switches of access.go apply first.
	f.Deny(PermAccessApps, true)
	if st, _ := call(t, f, "POST", acc+"apps/"+id+"/revoke_tokens", ""); st != 403 {
		t.Fatalf("denied: %d", st)
	}
}
