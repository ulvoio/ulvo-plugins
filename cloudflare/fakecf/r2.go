package fakecf

import (
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
)

// Round 14h: /accounts/{id}/r2/buckets and the token's id. The bucket API as
// the design note cites it (developers.cloudflare.com, r2 buckets): create is
// POST with {"name"}, get is GET /buckets/{name}, a name of 3 to 64
// characters. UNCONFIRMED against the real API: the codes below (10006 no
// such bucket, 10004 exists, 10042 R2 not enabled) and the HTTP status of the
// last.

// PermR2 is the permission Workers R2 Storage: Deny(PermR2, true) answers 403.
const PermR2 = "r2"

// r2State holds the account's buckets and the calls seen.
type r2State struct {
	buckets  map[string][]string // account -> bucket names
	disabled bool                // R2 is not switched on in the account
	calls    []string            // "METHOD /path" of each call
}

// tokenID is the id GET /user/tokens/verify answers (the S3 access key of
// round 14h is this id): 32 hex characters, as Cloudflare's token ids are.
func (f *Fake) tokenID() string { return "0123456789abcdef0123456789abcdef" }

// TokenID is that id, for tests.
func (f *Fake) TokenID() string { return f.tokenID() }

// R2Disable makes every bucket call answer that R2 is not enabled.
func (f *Fake) R2Disable(on bool) {
	f.mu.Lock()
	f.r2buckets.disabled = on
	f.mu.Unlock()
}

// R2Add puts a bucket in an account without a call (a bucket that exists).
func (f *Fake) R2Add(account, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.r2buckets.buckets == nil {
		f.r2buckets.buckets = map[string][]string{}
	}
	f.r2buckets.buckets[account] = append(f.r2buckets.buckets[account], name)
}

// R2Buckets lists the account's bucket names, sorted.
func (f *Fake) R2Buckets(account string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string{}, f.r2buckets.buckets[account]...)
	sort.Strings(out)
	return out
}

// R2Calls lists the calls to the bucket API, "METHOD /path" each.
func (f *Fake) R2Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.r2buckets.calls...)
}

func (f *Fake) r2Has(account, name string) bool {
	for _, n := range f.r2buckets.buckets[account] {
		if n == name {
			return true
		}
	}
	return false
}

// r2Buckets answers /accounts/{id}/r2/buckets[/{name}]. It runs under f.mu.
func (f *Fake) r2Buckets(w http.ResponseWriter, r *http.Request, parts []string, q url.Values, body string) {
	account := parts[1]
	f.r2buckets.calls = append(f.r2buckets.calls, r.Method+" "+r.URL.Path)
	switch {
	case f.denied[PermR2]:
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	case f.r2buckets.disabled:
		reply(w, 403, nil, nil, apiErr{10042, "Please enable R2 through the Cloudflare Dashboard."})
		return
	}
	switch {
	case len(parts) == 4 && r.Method == "GET":
		names := []map[string]any{}
		for _, n := range f.r2buckets.buckets[account] {
			names = append(names, map[string]any{"name": n})
		}
		reply(w, 200, map[string]any{"buckets": names}, nil)
	case len(parts) == 4 && r.Method == "POST":
		var in struct {
			Name string `json:"name"`
		}
		if json.Unmarshal([]byte(body), &in) != nil || len(in.Name) < 3 || len(in.Name) > 64 {
			reply(w, 400, nil, nil, apiErr{10005, "The bucket name is invalid"})
			return
		}
		if f.r2Has(account, in.Name) {
			reply(w, 409, nil, nil, apiErr{10004, "The bucket you tried to create already exists, and you own it."})
			return
		}
		if f.r2buckets.buckets == nil {
			f.r2buckets.buckets = map[string][]string{}
		}
		f.r2buckets.buckets[account] = append(f.r2buckets.buckets[account], in.Name)
		reply(w, 200, map[string]any{"name": in.Name}, nil)
	case len(parts) == 5 && r.Method == "GET":
		if !f.r2Has(account, parts[4]) {
			reply(w, 404, nil, nil, apiErr{10006, "The specified bucket does not exist."})
			return
		}
		reply(w, 200, map[string]any{"name": parts[4]}, nil)
	default:
		// No delete, no other method: Ulvo never deletes a bucket.
		reply(w, 404, nil, nil, apiErr{7003, "No route for that URI"})
	}
	_ = q
}
