package fakecf

import (
	"encoding/json"
	"fmt"
	"net/http"
)

// Round 14e: the fake's parts of Access the login needs beyond the console's
// collections (access.go): POST /accounts/{id}/access/apps/{id}/revoke_tokens,
// the check that an application's allowed_idps name providers that exist,
// and the check of a policy's include items (email, email_domain and the
// kinds the console uses). As in the 14d drill, every other path is
// access.go's.

// loginState is the login's own state of the fake.
type loginState struct {
	revoked    []string // names of the applications whose sessions were revoked
	revokeFail bool
}

// Revoked returns the names of the applications whose sessions were revoked,
// in order.
func (f *Fake) Revoked() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.login.revoked...)
}

// FailRevoke makes revoke_tokens answer 500 (on) or work again (off).
func (f *Fake) FailRevoke(on bool) {
	f.mu.Lock()
	f.login.revokeFail = on
	f.mu.Unlock()
}

// accessLogin answers a call of parts (["accounts", id, "access", ...]) that
// is the login's and reports whether it did. It runs under f.mu.
func (f *Fake) accessLogin(w http.ResponseWriter, r *http.Request, parts []string, body string) bool {
	res := parts[3]
	switch {
	case res == "apps" && len(parts) == 6 && parts[5] == "revoke_tokens":
		if r.Method != http.MethodPost {
			reply(w, 405, nil, nil, apiErr{7003, "method not allowed"})
			return true
		}
		app := f.byID(f.acc.apps, parts[4])
		if app == nil {
			reply(w, 404, nil, nil, apiErr{12130, "not found"})
			return true
		}
		if f.login.revokeFail {
			reply(w, 500, nil, nil, apiErr{1000, "the sessions could not be revoked"})
			return true
		}
		f.login.revoked = append(f.login.revoked, fmt.Sprint(app["name"]))
		reply(w, 200, nil, nil)
		return true
	case res == "apps" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		if msg := f.checkIdPs(body); msg != "" {
			reply(w, 400, nil, nil, apiErr{12130, msg})
			return true
		}
	case res == "policies" && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		if msg := checkInclude(body); msg != "" {
			reply(w, 400, nil, nil, apiErr{12130, msg})
			return true
		}
	}
	return false
}

// checkIdPs refuses an application whose allowed_idps names a provider that
// does not exist.
func (f *Fake) checkIdPs(body string) string {
	var in struct {
		AllowedIdPs []string `json:"allowed_idps"`
	}
	if json.Unmarshal([]byte(body), &in) != nil {
		return "" // access.go answers a body it cannot read
	}
	for _, id := range in.AllowedIdPs {
		if f.byID(f.acc.idps, id) == nil {
			return "allowed_idps: an identity provider does not exist"
		}
	}
	return ""
}

// checkInclude refuses an include item of an unknown kind or without its
// value.
func checkInclude(body string) string {
	var in struct {
		Include []map[string]map[string]any `json:"include"`
	}
	if json.Unmarshal([]byte(body), &in) != nil {
		return "include is not a list of rules"
	}
	for _, it := range in.Include {
		if len(it) != 1 {
			return "a rule of include must have one kind"
		}
		for kind, v := range it {
			switch kind {
			case "email":
				if s, _ := v["email"].(string); s == "" {
					return "email.email is required"
				}
			case "email_domain":
				if s, _ := v["domain"].(string); s == "" {
					return "email_domain.domain is required"
				}
			case "everyone", "service_token":
			default:
				return "unknown rule " + kind
			}
		}
	}
	return ""
}
