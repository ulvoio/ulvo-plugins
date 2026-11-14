package main

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
	"github.com/podos-org/podos-plugins/sdk/sdktest"
)

// manifest mirrors podos-plugin.toml (the SDK does not parse the TOML file;
// TestManifestMatches keeps the two equal).
var manifest = sdktest.Manifest{
	Name:            pluginName,
	Version:         pluginVersion,
	Protocols:       []string{sdk.ProtocolVersion},
	ExtensionPoints: []string{sdk.ExtDNS},
	Capabilities:    []string{sdk.CapDNS},
	Config:          []sdktest.ConfigField{{Name: "api_token", Type: "secret"}},
	Actions:         []string{"check"},
}

const testToken = "test-token-123456"

// TestConformance runs the Podos conformance suite (protocol section 12).
func TestConformance(t *testing.T) {
	const zone = "example.com."
	sdktest.RunConformance(t, sdktest.Target{
		Manifest: manifest,
		Config:   map[string]any{"api_token": testToken},
		New: func() sdktest.Instance {
			prov := newProvider(zone) // a fresh fake provider for every test
			return sdktest.Instance{
				Plugin: newPlugin(prov),
				DNS: &sdktest.DNSFixture{
					Zone: zone,
					Records: func() []sdktest.ProviderRecord {
						var out []sdktest.ProviderRecord
						for _, r := range prov.snapshot() {
							out = append(out, sdktest.ProviderRecord{Name: r.name, Type: r.typ, Value: r.value, Managed: r.owned})
						}
						return out
					},
					Seed: func(r sdktest.ProviderRecord) {
						prov.seed(record{name: r.Name, typ: r.Type, value: r.Value})
					},
				},
				// Provider calls block until their context ends.
				Hang: func() func() {
					prov.setHang(true)
					return func() { prov.setHang(false) }
				},
				// Provider calls fail with the given error.
				Fail: func(err error) func() {
					prov.setFail(err)
					return func() { prov.setFail(nil) }
				},
			}
		},
	})
}

// TestCheckAction shows how to test an action with the fake core.
func TestCheckAction(t *testing.T) {
	opts := sdktest.Options{Manifest: manifest, Config: map[string]any{"api_token": testToken}}
	core := sdktest.NewCore(t, opts)
	core.StartReady(newPlugin(newProvider("example.com.")))
	lines, err := core.Action(t.Context(), "check", nil)
	if err != nil || len(lines) != 2 {
		t.Fatalf("check: lines=%v err=%v", lines, err)
	}
}

// TestRateLimitIsUnavailableWithRetryAfter shows how a provider's answer
// becomes a protocol error.
func TestRateLimitIsUnavailableWithRetryAfter(t *testing.T) {
	var e *sdk.Error
	if err := errFromAPI(429, 30); !errors.As(err, &e) || e.Code != sdk.CodeUnavailable || e.RetryAfterSeconds != 30 {
		t.Fatalf("429: %v", err)
	}
	if err := errFromAPI(401, 0); !sdk.IsCode(err, sdk.CodeFailed) {
		t.Fatalf("401: %v", err)
	}
	if err := errFromAPI(503, 0); !sdk.IsCode(err, sdk.CodeUnavailable) {
		t.Fatalf("503: %v", err)
	}
	if err := errFromAPI(404, 0); !sdk.IsCode(err, sdk.CodeFailed) {
		t.Fatalf("404: %v", err)
	}
	if err := errFromAPI(200, 0); err != nil {
		t.Fatalf("200: %v", err)
	}
}

// --- the manifest file against the Go description ---

// tomlFile is what the test needs from podos-plugin.toml: the top-level keys
// and the keys of each [[config]] and [[action]] table. It reads one
// "key = value" per line; it is not a TOML parser.
type tomlFile struct {
	top     map[string]string
	configs []map[string]string
	actions []map[string]string
}

func readTOML(t *testing.T, path string) tomlFile {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f := tomlFile{top: map[string]string{}}
	cur := f.top
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(stripComment(line))
		switch {
		case line == "":
		case line == "[[config]]":
			cur = map[string]string{}
			f.configs = append(f.configs, cur)
		case line == "[[action]]":
			cur = map[string]string{}
			f.actions = append(f.actions, cur)
		case strings.HasPrefix(line, "["):
			cur = map[string]string{} // another table, for example [resources]
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("unreadable line %q", line)
			}
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return f
}

// stripComment removes a # comment that is not inside a string.
func stripComment(s string) string {
	inString := false
	for i, r := range s {
		switch {
		case r == '"':
			inString = !inString
		case r == '#' && !inString:
			return s[:i]
		}
	}
	return s
}

func text(v string) string { return strings.Trim(v, `"`) }

func list(v string) []string {
	v = strings.TrimSpace(strings.Trim(strings.TrimSpace(v), "[]"))
	if v == "" {
		return nil
	}
	var out []string
	for _, e := range strings.Split(v, ",") {
		out = append(out, text(strings.TrimSpace(e)))
	}
	return out
}

// TestManifestMatches keeps sdktest.Manifest equal to podos-plugin.toml.
func TestManifestMatches(t *testing.T) {
	f := readTOML(t, "podos-plugin.toml")
	if got := text(f.top["name"]); got != manifest.Name {
		t.Errorf("name: file %q, Go %q", got, manifest.Name)
	}
	if got := text(f.top["version"]); got != manifest.Version {
		t.Errorf("version: file %q, Go %q", got, manifest.Version)
	}
	for _, c := range []struct {
		key  string
		want []string
	}{
		{"protocols", manifest.Protocols},
		{"extension_points", manifest.ExtensionPoints},
		{"capabilities", manifest.Capabilities},
	} {
		if got := list(f.top[c.key]); !slices.Equal(got, c.want) {
			t.Errorf("%s: file %v, Go %v", c.key, got, c.want)
		}
	}
	var fields []sdktest.ConfigField
	for _, c := range f.configs {
		fields = append(fields, sdktest.ConfigField{Name: text(c["name"]), Type: text(c["type"])})
	}
	if !slices.Equal(fields, manifest.Config) {
		t.Errorf("config fields: file %v, Go %v", fields, manifest.Config)
	}
	var actions []string
	for _, a := range f.actions {
		actions = append(actions, text(a["name"]))
	}
	if !slices.Equal(actions, manifest.Actions) {
		t.Errorf("actions: file %v, Go %v", actions, manifest.Actions)
	}
	// The plugin must implement what the manifest declares.
	p := newPlugin(newProvider())
	for _, a := range actions {
		if p.Actions[a] == nil {
			t.Errorf("action %q is in the manifest but not in the plugin", a)
		}
	}
}

// TestManifestReaderReadsTheSpecExample guards the little reader itself.
func TestManifestReaderReadsTheSpecExample(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/m.toml"
	src := "name = \"x\"  # a # in a comment\nprotocols = [\"0.1\", \"0.2\"]\n[resources]\nmemory = \"64M\"\n[[config]]\nname = \"a#b\"\ntype = \"secret\"\n[[action]]\nname = \"check\"\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	f := readTOML(t, path)
	if text(f.top["name"]) != "x" || !slices.Equal(list(f.top["protocols"]), []string{"0.1", "0.2"}) ||
		len(f.configs) != 1 || text(f.configs[0]["name"]) != "a#b" || len(f.actions) != 1 {
		t.Fatalf("read %+v", f)
	}
}
