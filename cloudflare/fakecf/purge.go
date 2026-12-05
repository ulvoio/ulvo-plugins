package fakecf

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Round 14f: POST /zones/{id}/purge_cache, as the real API answers it for a
// purge by host name (the only kind the plugin sends). The fake refuses any
// other body, as it must never be asked for one (F6).

// PermCachePurge is the permission Zone, Cache Purge, Purge: Deny it for 403.
const PermCachePurge = "cache_purge"

// maxPurgeHostsPerCall is Cloudflare's limit of hosts in one request.
const maxPurgeHostsPerCall = 100

// PurgeCall is one accepted purge request.
type PurgeCall struct {
	Zone  string // the zone's name
	Hosts []string
}

// purgeState is what the fake saw purged.
type purgeState struct {
	calls     []PurgeCall
	rateLimit int // the next n requests answer 429 (error 1134)
}

// LimitPurge makes the next n purge requests answer 429, as a plan's rate
// limit does.
func (f *Fake) LimitPurge(n int) {
	f.mu.Lock()
	f.purges.rateLimit = n
	f.mu.Unlock()
}

// Purged returns the accepted purge requests in order.
func (f *Fake) Purged() []PurgeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PurgeCall(nil), f.purges.calls...)
}

// purgeCache answers POST /zones/{id}/purge_cache. It runs under f.mu.
func (f *Fake) purgeCache(w http.ResponseWriter, r *http.Request, parts []string, body string) {
	if r.Method != http.MethodPost {
		reply(w, 405, nil, nil, apiErr{10405, "Method not allowed"})
		return
	}
	if f.denied[PermCachePurge] && f.purgeDenied401 != 0 {
		reply(w, 401, nil, nil, apiErr{f.purgeDenied401, "Authentication error"})
		return
	}
	if f.denied[PermCachePurge] {
		reply(w, 403, nil, nil, apiErr{10000, "Authentication error"})
		return
	}
	z := f.zoneByID(parts[1])
	if z == nil {
		reply(w, 404, nil, nil, apiErr{7003, "Could not route to /zones/" + parts[1] + "/purge_cache, perhaps your object identifier is invalid?"})
		return
	}
	var in map[string]json.RawMessage
	if json.Unmarshal([]byte(body), &in) != nil {
		reply(w, 400, nil, nil, apiErr{1012, "Request body is invalid"})
		return
	}
	var hosts []string
	if raw, ok := in["hosts"]; !ok || len(in) != 1 || json.Unmarshal(raw, &hosts) != nil || len(hosts) == 0 {
		// purge_everything, files, prefixes and tags are not accepted here.
		reply(w, 400, nil, nil, apiErr{1012, "Request must contain exactly one of: hosts"})
		return
	}
	if len(hosts) > maxPurgeHostsPerCall {
		reply(w, 400, nil, nil, apiErr{1013, "Too many hosts in one request"})
		return
	}
	for _, h := range hosts {
		if h != z.Name && !strings.HasSuffix(h, "."+z.Name) {
			reply(w, 400, nil, nil, apiErr{1012, "Host " + h + " is not in this zone"})
			return
		}
	}
	if f.purges.rateLimit > 0 {
		f.purges.rateLimit--
		reply(w, 429, nil, nil, apiErr{1134, "Too many requests: the purge limit was reached"})
		return
	}
	f.purges.calls = append(f.purges.calls, PurgeCall{Zone: z.Name, Hosts: append([]string(nil), hosts...)})
	reply(w, 200, map[string]any{"id": f.id("purge")}, nil)
}

// PurgeRaw sends a body to the purge endpoint of a zone as the plugin's token
// and returns the status; a test uses it to prove what the fake refuses.
func (f *Fake) PurgeRaw(zoneID, body string) int {
	req, _ := http.NewRequest(http.MethodPost, f.URL()+"/zones/"+zoneID+"/purge_cache", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	return resp.StatusCode
}
