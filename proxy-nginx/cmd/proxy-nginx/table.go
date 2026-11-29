package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/podos-org/podos-plugins/sdk"
)

// state is what the dictionaries of the running nginx hold: zone -> key -> value.
type state map[string]map[string]string

func newState() state {
	return state{"routes": {}, "hosts": {}, "certs": {}}
}

type hostRec struct {
	T int    `json:"t"`
	R bool   `json:"r,omitempty"`
	H bool   `json:"h,omitempty"`
	C string `json:"c,omitempty"`
}

type routeRec struct {
	ID string   `json:"id"`
	B  []string `json:"b,omitempty"`
	D  string   `json:"d,omitempty"`
	M  int64    `json:"m,omitempty"`
	T  int      `json:"t,omitempty"`
	PO bool     `json:"po,omitempty"`
	AP bool     `json:"ap,omitempty"`
	SH string   `json:"sh,omitempty"`
}

func normPath(p string) string {
	if p == "" || p[0] != '/' {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	return p
}

func checkName(h string) error {
	if strings.ContainsAny(h, " \t\r\n\x00") {
		return fmt.Errorf("host %q has a blank", h)
	}
	return nil
}

// wanted turns a table into dictionary entries (without certificates, which
// are fetched by ID) and the certificate IDs the table needs.
func wanted(t sdk.ProxyTable) (state, []string, error) {
	w := newState()
	var ids []string
	if _, err := netip.ParseAddrPort(t.DaemonBackend); err != nil {
		return nil, nil, fmt.Errorf("daemon_backend: %w", err)
	}
	w["hosts"][" daemon"] = t.DaemonBackend
	w["hosts"][" attempts"] = fmt.Sprint(t.Limits.DialAttempts)
	seen := map[string]bool{}
	for _, h := range t.Hosts {
		k := strings.ToLower(h.Host)
		if err := checkName(k); err != nil || k == "" {
			return nil, nil, fmt.Errorf("host %q is not valid", h.Host)
		}
		r := hostRec{R: h.RedirectHTTPS, H: h.HSTS}
		if h.TLS == "on" {
			if h.Certificate == "" {
				return nil, nil, fmt.Errorf("host %s: tls on without a certificate", k)
			}
			r.T, r.C = 1, h.Certificate
			if !seen[h.Certificate] {
				seen[h.Certificate] = true
				ids = append(ids, h.Certificate)
			}
		}
		b, _ := json.Marshal(r)
		w["hosts"][k] = string(b)
	}
	for _, rt := range t.Routes {
		k := strings.ToLower(rt.Host)
		if err := checkName(k); err != nil {
			return nil, nil, err
		}
		if rt.ToDaemon != "" && len(rt.Backends) > 0 {
			return nil, nil, fmt.Errorf("route %s has backends and to_daemon", rt.ID)
		}
		rec := routeRec{ID: rt.ID, D: rt.ToDaemon, M: rt.MaxBodyBytes, T: rt.ResponseTimeoutSeconds,
			PO: rt.PlainOnly, AP: rt.AllowPlainHTTP, SH: rt.SecurityHeaders}
		for _, b := range rt.Backends {
			if _, err := netip.ParseAddrPort(b.Addr); err != nil {
				return nil, nil, fmt.Errorf("route %s: backend: %w", rt.ID, err)
			}
			rec.B = append(rec.B, b.Addr)
		}
		b, _ := json.Marshal(rec)
		w["routes"][k+" "+normPath(rt.Path)] = string(b)
	}
	return w, ids, nil
}

func countBackends(t sdk.ProxyTable) int {
	n := 0
	for _, r := range t.Routes {
		n += len(r.Backends)
	}
	return n
}
