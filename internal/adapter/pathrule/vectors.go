package pathrule

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// VectorsSHA256 is the SHA-256 of testdata/rules15f.json (the same file, byte
// for byte, in the core and in the plugins repository, and the same constant).
// A test in each repository holds the file to it.
const VectorsSHA256 = "0f979f920c6f64bbefb91bd41c806c5719eb5e1c183660befe1839b3541ab3cf"

// VectorsVersion is the version of the vectors file's format.
const VectorsVersion = 1

// The groups of requests, one per conformance case.
var VectorGroups = []string{
	"rules_features_hello", "rules_clean_path_guarded", "rules_clean_path_unguarded",
	"rules_exact_and_prefix", "rules_exact_host_no_wildcard", "rules_host_spellings",
	"rules_rewrite", "rules_redirect", "rules_response_headers", "rules_addresses",
	"rules_order", "rules_limits", "rules_failure_modes", "rules_refuse_vectors",
}

// The peers a request may come from: the runner binds that local address.
var VectorPeers = []string{"127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"}

// Vectors is the shared test file: pure functions are checked by [Vectors.Run];
// tables and requests are run against a real proxy and against the core's
// tester by the runners of those.
type Vectors struct {
	Version               int                    `json:"version"`
	ClosedResponseHeaders []string               `json:"closed_response_headers"`
	Clean                 []CleanVector          `json:"clean"`
	Hosts                 []HostVector           `json:"hosts"`
	Encode                []EncodeVector         `json:"encode"`
	Locations             []LocationVector       `json:"locations"`
	Accept                []FieldsVector         `json:"accept"`
	Refuse                []RefuseVector         `json:"refuse"`
	Tables                map[string]VectorTable `json:"tables"`
	Requests              []VectorRequest        `json:"requests"`
}

// CleanVector: a raw path, its cleaned form, and whether a guarded host
// refuses its spelling.
type CleanVector struct {
	Raw       string `json:"raw"`
	Clean     string `json:"clean"`
	OK        bool   `json:"ok"`
	Ambiguous bool   `json:"ambiguous"`
}

// HostVector: a Host header or SNI name and its key.
type HostVector struct {
	Raw string `json:"raw"`
	Key string `json:"key"`
	OK  bool   `json:"ok"`
}

// EncodeVector: the request URI sent for a rewritten route.
type EncodeVector struct {
	Route    string `json:"route"`
	Rewrite  string `json:"rewrite"`
	Clean    string `json:"clean"`
	Query    string `json:"query"`
	Upstream string `json:"upstream"`
}

// LocationVector: the Location header of a redirect.
type LocationVector struct {
	Route    string `json:"route"`
	To       string `json:"to"`
	KeepPath bool   `json:"keep_path"`
	Clean    string `json:"clean"`
	Query    string `json:"query"`
	Location string `json:"location"`
}

// FieldsVector is a rule that [CheckFields] accepts.
type FieldsVector struct {
	Name   string `json:"name"`
	Fields Fields `json:"fields"`
}

// RefuseVector is a rule that [CheckFields] refuses, with the field it names.
type RefuseVector struct {
	Name   string `json:"name"`
	Fields Fields `json:"fields"`
	Field  string `json:"field"`
}

// VectorTable is a small table: the hosts and routes of a test.
type VectorTable struct {
	Hosts  []VectorHost  `json:"hosts"`
	Routes []VectorRoute `json:"routes"`
}

// VectorHost is a host of a vector table; TLS is the core's mode (auto,
// self-signed, off, cert).
type VectorHost struct {
	Host    string `json:"host"`
	TLS     string `json:"tls"`
	Guarded bool   `json:"guarded,omitempty"`
}

// VectorRoute is a route with the wire's field names. Backend is a letter the
// runner maps to a test backend; "" is no backend.
type VectorRoute struct {
	ID                     string `json:"id"`
	Host                   string `json:"host"`
	Path                   string `json:"path"`
	Backend                string `json:"backend"`
	AllowPlainHTTP         bool   `json:"allow_plain_http,omitempty"`
	MaxBodyBytes           int64  `json:"max_body_bytes,omitempty"`
	ResponseTimeoutSeconds int    `json:"response_timeout_seconds,omitempty"`
	Fields
}

// VectorRequest is one request and what must come of it.
type VectorRequest struct {
	Name      string            `json:"name"`
	Group     string            `json:"group"`
	Table     string            `json:"table"`
	Scheme    string            `json:"scheme"`
	Host      string            `json:"host"`
	Method    string            `json:"method"`
	Raw       string            `json:"raw"` // the request target as written, sent as it is
	Peer      string            `json:"peer"`
	Headers   map[string]string `json:"headers"`
	BodyBytes int               `json:"body_bytes"`
	Want      VectorWant        `json:"want"`
}

// VectorWant is the answer a request must get.
type VectorWant struct {
	Status   int               `json:"status"`
	Route    string            `json:"route"`    // the route id that answered, "" for none
	Backend  string            `json:"backend"`  // the backend letter that was reached, "" for none
	Upstream string            `json:"upstream"` // the request URI the backend saw
	Location string            `json:"location"`
	Headers  map[string]string `json:"headers"` // response headers, byte for byte
	Absent   []string          `json:"absent"`  // response headers that must not be there
	Reason   string            `json:"reason"`
}

// LoadVectors parses the vectors file and checks its structure: the version,
// the closed header list, names, tables, groups and peers. It does not check
// the answers (see [Vectors.Run]).
func LoadVectors(data []byte) (Vectors, error) {
	var v Vectors
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return Vectors{}, fmt.Errorf("vectors: %w", err)
	}
	if v.Version != VectorsVersion {
		return Vectors{}, fmt.Errorf("vectors: version %d, want %d", v.Version, VectorsVersion)
	}
	if !slices.Equal(v.ClosedResponseHeaders, ClosedResponseHeaders) {
		return Vectors{}, errors.New("vectors: closed_response_headers differ from ClosedResponseHeaders")
	}
	names := map[string]bool{}
	for _, list := range [][]string{names2(v.Accept), names3(v.Refuse)} {
		for _, n := range list {
			if n == "" || names[n] {
				return Vectors{}, fmt.Errorf("vectors: name %q is empty or used twice", n)
			}
			names[n] = true
		}
	}
	for name, t := range v.Tables {
		for i := range t.Routes {
			r := &t.Routes[i]
			if len(r.Allow) > 0 {
				r.AllowSet = true
			}
			if r.ID == "" || r.Host == "" {
				return Vectors{}, fmt.Errorf("vectors: table %s has a route without id or host", name)
			}
		}
	}
	reqNames := map[string]bool{}
	for _, q := range v.Requests {
		switch {
		case q.Name == "" || reqNames[q.Name]:
			return Vectors{}, fmt.Errorf("vectors: request name %q is empty or used twice", q.Name)
		case !slices.Contains(VectorGroups, q.Group):
			return Vectors{}, fmt.Errorf("vectors: request %s: unknown group %q", q.Name, q.Group)
		case !slices.Contains(VectorPeers, q.Peer):
			return Vectors{}, fmt.Errorf("vectors: request %s: peer %q is not one of %v", q.Name, q.Peer, VectorPeers)
		case q.Scheme != "http" && q.Scheme != "https":
			return Vectors{}, fmt.Errorf("vectors: request %s: scheme %q", q.Name, q.Scheme)
		}
		if _, ok := v.Tables[q.Table]; !ok {
			return Vectors{}, fmt.Errorf("vectors: request %s: no table %q", q.Name, q.Table)
		}
		reqNames[q.Name] = true
	}
	return v, nil
}

func names2(l []FieldsVector) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = x.Name
	}
	return out
}

func names3(l []RefuseVector) []string {
	out := make([]string, len(l))
	for i, x := range l {
		out[i] = x.Name
	}
	return out
}

// Run checks the groups that are pure functions of this package (clean, hosts,
// encode, locations, accept, refuse) and returns one text per failure; none
// means all pass.
func (v Vectors) Run() []string {
	var fails []string
	bad := func(format string, args ...any) { fails = append(fails, fmt.Sprintf(format, args...)) }
	for _, c := range v.Clean {
		clean, ok := CleanPath(c.Raw)
		if ok != c.OK || clean != c.Clean {
			bad("clean %q: got %q, %v; want %q, %v", c.Raw, clean, ok, c.Clean, c.OK)
		}
		if Ambiguous(c.Raw) != c.Ambiguous {
			bad("ambiguous %q: got %v, want %v", c.Raw, !c.Ambiguous, c.Ambiguous)
		}
	}
	for _, h := range v.Hosts {
		key, ok := HostKey(h.Raw)
		if key != h.Key || ok != h.OK {
			bad("host %q: got %q, %v; want %q, %v", h.Raw, key, ok, h.Key, h.OK)
		}
	}
	for _, e := range v.Encode {
		if got := Upstream(e.Route, e.Rewrite, e.Clean, e.Query); got != e.Upstream {
			bad("upstream route %q rewrite %q clean %q query %q: got %q, want %q", e.Route, e.Rewrite, e.Clean, e.Query, got, e.Upstream)
		}
	}
	for _, l := range v.Locations {
		a := Answer{Status: 302, Location: l.To, KeepPath: l.KeepPath}
		if got := Location(a, l.Route, l.Clean, l.Query); got != l.Location {
			bad("location route %q to %q clean %q query %q: got %q, want %q", l.Route, l.To, l.Clean, l.Query, got, l.Location)
		}
	}
	for _, a := range v.Accept {
		if ps := CheckFields(a.Fields); len(ps) > 0 {
			bad("accept %s: refused: %v", a.Name, ps)
		}
	}
	for _, r := range v.Refuse {
		ps := CheckFields(r.Fields)
		if !slices.ContainsFunc(ps, func(p Problem) bool { return p.Field == r.Field }) {
			bad("refuse %s: want a problem on %q, got %v", r.Name, r.Field, ps)
		}
	}
	return fails
}

// PeerAddr returns the request's peer address as the runner binds it.
func (q VectorRequest) PeerAddr() netip.Addr {
	a, err := netip.ParseAddr(q.Peer)
	if err != nil {
		return netip.Addr{}
	}
	return a
}
