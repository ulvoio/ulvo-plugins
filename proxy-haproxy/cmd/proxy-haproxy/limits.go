package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Round 15f-2: password, rate, requests in flight, cookie flags and request
// headers. Records of the new per-id maps (the map names are in conf.go):
//
//	ra      AUTHID                      the route asks for a password; the record is below
//	authk   KEYB64;REALM                by auth id: the HMAC key (base64 of the 32 bytes) and the realm (pct)
//	auth    HASH                        by "AUTHID:USER": hex(HMAC-SHA256(key, user ":" password)), lower case
//	rate    ORIGIN;N;PER                the origin route's id, requests, seconds (1 or 60)
//	busy    ORIGIN;MAX                  the origin route's id and the requests in flight
//	rq      sN=VALUE,rN,...             slot N (pathrule.RequestHeaderNames) set (VALUE pct) or removed
//	ck      SECURE;HTTPONLY;SAMESITE    0 or 1 each, and "", lax, strict or none
//
// The key, the hashes and the user names live only in the maps (files in the
// memory-backed directory, mode 0600, and the process): no log, error, refused
// reason or status ever holds one (F17).

var (
	authIDPattern = regexp.MustCompile(`^a-[0-9a-f]{16}$`)
	userPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

// authRec is a checked auth record in the form of the maps.
type authRec struct {
	ID     string
	KeyB64 string
	Realm  string
	Users  []sdk.ProxyAuthUser
}

// checkAuthRecord checks a record of the table again and converts its key.
// The error never holds a key, a hash or a name.
func checkAuthRecord(a sdk.ProxyAuthRecord) (authRec, error) {
	pa := pathrule.AuthRecord{ID: a.ID, Realm: a.Realm, Key: a.Key}
	for _, u := range a.Users {
		pa.Users = append(pa.Users, pathrule.AuthUser{Name: u.Name, Hash: u.Hash})
	}
	if ps := pathrule.CheckAuth(pa); len(ps) > 0 {
		return authRec{}, fmt.Errorf("the auth record is not valid (%s)", ps[0].Field)
	}
	key, err := hex.DecodeString(a.Key)
	if err != nil || len(key) != 32 {
		return authRec{}, fmt.Errorf("the auth record is not valid (auth.key)")
	}
	return authRec{ID: a.ID, KeyB64: base64.StdEncoding.EncodeToString(key), Realm: a.Realm, Users: a.Users}, nil
}

// buildLimits fills the round 15f-2 records of a route. A value is held to its
// pattern a second time, as for the other fields.
func buildLimits(rt sdk.ProxyRoute, out *rules) (string, error) {
	if rt.Auth != "" {
		if !authIDPattern.MatchString(rt.Auth) {
			return "auth", fmt.Errorf("the auth id is not valid")
		}
		out.Auth = rt.Auth
	}
	if x := rt.Rate; x != nil {
		if !idPattern.MatchString(x.ID) || x.Requests < 1 || x.Requests > pathrule.MaxRateRequests || (x.PerSeconds != 1 && x.PerSeconds != 60) {
			return "rate", fmt.Errorf("the rate is out of its bounds")
		}
		out.Rate = fmt.Sprintf("%s;%d;%d", x.ID, x.Requests, x.PerSeconds)
	}
	if x := rt.MaxRequests; x != nil {
		if !idPattern.MatchString(x.ID) || x.Requests < 1 || x.Requests > pathrule.MaxInFlight {
			return "max_requests", fmt.Errorf("max_requests is out of its bounds")
		}
		out.Busy = fmt.Sprintf("%s;%d", x.ID, x.Requests)
	}
	if c := rt.Cookies; c != nil && (c.Secure || c.HTTPOnly || c.SameSite != "") {
		switch c.SameSite {
		case "", "lax", "strict", "none":
		default:
			return "cookies", fmt.Errorf("same_site is not valid")
		}
		if c.SameSite == "none" && !c.Secure {
			return "cookies", fmt.Errorf("same_site none needs secure")
		}
		b := func(v bool) string {
			if v {
				return "1"
			}
			return "0"
		}
		out.CK = b(c.Secure) + ";" + b(c.HTTPOnly) + ";" + c.SameSite
	}
	if h := rt.RequestHeaders; h != nil && (len(h.Set) > 0 || len(h.Remove) > 0) {
		rec, err := requestHeaderRecord(h)
		if err != nil {
			return "request_headers", err
		}
		out.RQ = rec
	}
	return "", nil
}

// headerSlot is the slot of a canonical request header name.
func headerSlot(name string) int {
	return slices.IndexFunc(pathrule.RequestHeaderNames, func(n pathrule.ReqHeaderName) bool { return n.Name == name })
}

func requestHeaderRecord(h *sdk.ProxyReqHeaders) (string, error) {
	var items []string
	seen := map[int]bool{}
	for _, kv := range h.Set {
		i := headerSlot(kv[0])
		if i < 0 || pathrule.RequestHeaderNames[i].Mode != pathrule.SetOrRemove || seen[i] {
			return "", fmt.Errorf("%q cannot be set", clipText(kv[0]))
		}
		seen[i] = true
		v := kv[1]
		if len(v) < 1 || len(v) > pathrule.MaxReqHeaderValue {
			return "", fmt.Errorf("the value of %s is not 1 to %d bytes", kv[0], pathrule.MaxReqHeaderValue)
		}
		for j := 0; j < len(v); j++ {
			if v[j] < 0x20 || v[j] > 0x7e {
				return "", fmt.Errorf("the value of %s has a byte outside 0x20 to 0x7E", kv[0])
			}
		}
		items = append(items, fmt.Sprintf("s%d=%s", i, pct(v)))
	}
	for _, n := range h.Remove {
		i := headerSlot(n)
		if i < 0 || seen[i] {
			return "", fmt.Errorf("%q cannot be removed", clipText(n))
		}
		seen[i] = true
		items = append(items, fmt.Sprintf("r%d", i))
	}
	return strings.Join(items, ","), nil
}
