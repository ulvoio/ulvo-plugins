package sdk

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// redacted replaces a secret value wherever the SDK prints or sends one.
const redacted = "[redacted]"

// minSecretLen is the shortest secret value that is removed from messages.
// A shorter value would also match ordinary words, so it cannot be protected
// by substitution; keep such a value out of every message yourself.
const minSecretLen = 4

// Config is the plugin's configuration as the core hands it over. Field names
// and types are those of the manifest. Numbers arrive as float64; use the
// accessors.
//
// Printing a Config (%v, %+v, %#v, String, slog) shows the fields named in
// secret_fields as [redacted]. The JSON form is the wire form and holds the
// real values: do not marshal a Config into a log.
type Config struct {
	values map[string]any
	secret map[string]bool
}

// NewConfig returns a Config with the given values; secretFields names the
// fields whose values are secrets. Plugins get their Config from the SDK;
// this is for tests of a plugin's own configuration code.
func NewConfig(values map[string]any, secretFields ...string) Config {
	return Config{values: values}.withSecrets(secretFields)
}

func (c Config) withSecrets(names []string) Config {
	c.secret = make(map[string]bool, len(names))
	for _, n := range names {
		c.secret[n] = true
	}
	return c
}

// MarshalJSON writes the values (the wire form).
func (c Config) MarshalJSON() ([]byte, error) {
	if c.values == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(c.values)
}

// UnmarshalJSON reads the values. The secret fields are marked by the
// enclosing HelloResponse or ConfigResponse.
func (c *Config) UnmarshalJSON(b []byte) error {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	c.values, c.secret = m, nil
	return nil
}

// Text returns a string, enum or secret field; "" when absent or not a string.
func (c Config) Text(name string) string {
	s, _ := c.values[name].(string)
	return s
}

// Bool returns a bool field; false when absent.
func (c Config) Bool(name string) bool {
	b, _ := c.values[name].(bool)
	return b
}

// Int returns an int field; 0 when absent or not a whole number.
func (c Config) Int(name string) int {
	switch v := c.values[name].(type) {
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
			return int(v)
		}
	case int:
		return v
	case json.Number:
		n, err := v.Int64()
		if err == nil {
			return int(n)
		}
	}
	return 0
}

// StringList returns a string-list or cidr-list field; nil when absent.
func (c Config) StringList(name string) []string {
	switch v := c.values[name].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// The configuration of a provider instance (protocol 0.4, PROTOCOL.md 18.2)
// is not the manifest's flat set of fields: it has the keys "settings" (the
// connection's non-secret values), "secrets" (the secret values; only in the
// first hello of a container run), "server_id", "connection" and
// "edge_target". "secrets" is always named in secret_fields, so it prints as
// [redacted] and every value in it is removed from log lines and errors.

// Settings returns the connection's non-secret settings as text; nil when
// absent. A value that is not a string is left out.
func (c Config) Settings() map[string]string { return c.textMap("settings") }

// Secret returns one secret value of a provider instance ("" when absent, as
// after the first hello of a run). Never log it.
func (c Config) Secret(name string) string { return c.textMap("secrets")[name] }

// ServerID is the server's id (a provider instance's configuration).
func (c Config) ServerID() string { return c.Text("server_id") }

// Connection is the label of the connection, "default" or "project/NAME", for
// words only.
func (c Config) Connection() string { return c.Text("connection") }

// ConnectionID is the connection's scope as the core sends it: "default" for
// the server's own connection, else the project's ID (never its name). A
// provider that writes records puts it into their mark, so that two
// connections with a token for the same zone never touch each other's.
func (c Config) ConnectionID() string { return c.Text("connection_id") }

// EdgeTarget is the address ("host:port") of the proxy's edge listener.
func (c Config) EdgeTarget() string { return c.Text("edge_target") }

func (c Config) textMap(name string) map[string]string {
	var out map[string]string
	switch m := c.values[name].(type) {
	case map[string]string:
		out = make(map[string]string, len(m))
		for k, v := range m {
			out[k] = v
		}
	case map[string]any:
		out = make(map[string]string, len(m))
		for k, v := range m {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

// printable is the map with secret values replaced.
func (c Config) printable() map[string]any {
	out := make(map[string]any, len(c.values))
	for k, v := range c.values {
		if c.secret[k] {
			out[k] = redacted
		} else {
			out[k] = v
		}
	}
	return out
}

// String shows the configuration without its secret values.
func (c Config) String() string { return fmt.Sprint(c.printable()) }

// GoString is the %#v form, also without secret values.
func (c Config) GoString() string { return fmt.Sprintf("sdk.Config%#v", c.printable()) }

// Format implements fmt.Formatter so that no verb prints a secret.
func (c Config) Format(f fmt.State, verb rune) {
	fmt.Fprintf(f, fmt.FormatString(f, verb), c.printable())
}

// LogValue implements slog.LogValuer.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// secretTexts returns the text of every secret value: a string as it is,
// other scalars as they print, lists element by element.
func (c Config) secretTexts() []string {
	var out []string
	var add func(v any)
	add = func(v any) {
		switch x := v.(type) {
		case nil:
		case string:
			out = append(out, x)
		case bool:
			out = append(out, strconv.FormatBool(x))
		case float64:
			out = append(out, strconv.FormatFloat(x, 'f', -1, 64))
		case json.Number:
			out = append(out, x.String())
		case []any:
			for _, e := range x {
				add(e)
			}
		case []string:
			for _, e := range x {
				add(e)
			}
		case map[string]any: // "secrets" of a provider instance
			for _, e := range x {
				add(e)
			}
		case map[string]string:
			for _, e := range x {
				add(e)
			}
		default:
			out = append(out, fmt.Sprint(x))
		}
	}
	for name := range c.secret {
		add(c.values[name])
	}
	return out
}

// redactor removes the values of secret fields from text. It is a safety
// net, not a guarantee: encoded forms of a secret (base64, URL escaping, a
// hash) are not recognised, and values shorter than minSecretLen are not
// removed. Values of earlier configurations stay known, in case a rejected
// configuration was already used.
type redactor struct {
	mu     sync.Mutex
	values []string // longest first
}

const maxKnownSecrets = 256

// learn adds the secret values of cfg.
func (r *redactor) learn(cfg Config) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range cfg.secretTexts() {
		if len(v) < minSecretLen {
			continue
		}
		known := false
		for _, o := range r.values {
			if o == v {
				known = true
				break
			}
		}
		if !known {
			r.values = append(r.values, v)
		}
	}
	if n := len(r.values); n > maxKnownSecrets {
		r.values = r.values[n-maxKnownSecrets:]
	}
	sort.SliceStable(r.values, func(i, j int) bool { return len(r.values[i]) > len(r.values[j]) })
}

// apply returns s without any known secret value.
func (r *redactor) apply(s string) string {
	r.mu.Lock()
	values := append([]string(nil), r.values...)
	r.mu.Unlock()
	for _, v := range values {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, redacted)
		}
	}
	return s
}

// redactWriter filters everything written to the plugin log.
type redactWriter struct {
	w io.Writer
	r *redactor
}

func (rw redactWriter) Write(p []byte) (int, error) {
	if _, err := rw.w.Write([]byte(rw.r.apply(string(p)))); err != nil {
		return 0, err
	}
	return len(p), nil
}
