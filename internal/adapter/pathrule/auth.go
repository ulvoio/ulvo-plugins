package pathrule

// The password of round 15f-2 (basic_auth): the rule's keys, the auth record
// of the wire, the Basic credentials and the hash. Nothing here reads or logs a
// secret value beyond the arguments it is given, and no error holds one.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"
)

// BasicAuth is the rule's password: a realm and users, each user's password
// being the secret named in the value ("${secret.NAME}"). JSON false (Off)
// ends an inherited password.
type BasicAuth struct {
	Off   bool              `json:"-"`               // marshals as false; the object form never has it
	Realm string            `json:"realm,omitempty"` // "" is "Private"
	Users map[string]string `json:"users,omitempty"` // name -> "${secret.NAME}"
}

type basicAuthObject struct {
	Realm string            `json:"realm,omitempty"`
	Users map[string]string `json:"users,omitempty"`
}

// MarshalJSON writes false for Off, else the object.
func (b BasicAuth) MarshalJSON() ([]byte, error) {
	if b.Off {
		if b.Realm != "" || len(b.Users) > 0 {
			return nil, errors.New("basic_auth is false but holds a realm or users")
		}
		return []byte("false"), nil
	}
	return json.Marshal(basicAuthObject{Realm: b.Realm, Users: b.Users})
}

// UnmarshalJSON reads false or the object. true, any other type and any
// unknown key are refused.
func (b *BasicAuth) UnmarshalJSON(data []byte) error {
	t := bytes.TrimSpace(data)
	switch string(t) {
	case "false":
		*b = BasicAuth{Off: true}
		return nil
	case "null":
		return nil
	case "true":
		return errors.New("basic_auth: true is not a value; give users, or false")
	}
	if len(t) == 0 || t[0] != '{' {
		return errors.New("basic_auth: must be false or an object with realm and users")
	}
	var o basicAuthObject
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return fmt.Errorf("basic_auth: %w", err)
	}
	*b = BasicAuth{Realm: o.Realm, Users: o.Users}
	return nil
}

// AuthRecord is one password on the wire: the table's auth list holds one per
// rule that sets a password.
type AuthRecord struct {
	ID    string     `json:"id"` // AuthID: "a-" + 16 hex
	Realm string     `json:"realm"`
	Key   string     `json:"key"`   // 64 lower-case hex digits
	Users []AuthUser `json:"users"` // 0..16, sorted by name; 0: nobody gets in
}

// AuthUser is one user of an AuthRecord.
type AuthUser struct {
	Name string `json:"name"`
	Hash string `json:"hash"` // 64 lower-case hex: HMAC-SHA256(key, name ":" password)
}

// AuthID is the id of the record of a rule: "a-" and 16 hex digits of the
// SHA-256 of the environment id, NUL, the holder service, NUL and the rule's
// path (and NUL "=" for an exact rule): one record per rule, whatever the
// number of domain entries.
func AuthID(envID, holder, path string, exact bool) string {
	in := envID + "\x00" + holder + "\x00" + path
	if exact {
		in += "\x00="
	}
	sum := sha256.Sum256([]byte(in))
	return "a-" + hex.EncodeToString(sum[:8])
}

// CredKind says what an Authorization header holds.
type CredKind int

const (
	CredNone CredKind = iota // absent or another scheme: 401, not counted
	CredBad                  // Basic that cannot be read: 401, counted
	CredOK                   // Basic with a user and a password to check
)

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// splitScheme returns the auth scheme of a header value and the rest. Blanks
// are space and TAB; leading ones are skipped.
func splitScheme(header string) (scheme, rest string) {
	i := 0
	for i < len(header) && isBlank(header[i]) {
		i++
	}
	j := i
	for j < len(header) && !isBlank(header[j]) {
		j++
	}
	return header[i:j], header[j:]
}

func equalFold(a, b string) bool { // ASCII only
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// IsBasic reports whether the header's scheme is "Basic" in any case. The
// proxy removes such a header toward the application on a host that has a
// password (preemptive credentials), well-formed or not.
func IsBasic(header string) bool {
	s, _ := splitScheme(header)
	return equalFold(s, "Basic")
}

// HasBasic reports whether any element of a comma-joined Authorization value
// is of scheme Basic ("Bearer t, Basic c" has one; IsBasic reads the first
// scheme only). On a host that has a password the proxy removes a value that
// HasBasic toward the application, whole.
func HasBasic(header string) bool {
	for _, el := range splitDirectives(header) {
		if IsBasic(el) {
			return true
		}
	}
	return false
}

// BasicCredentials reads an Authorization header: the scheme Basic in any
// case, one or more blanks, 1 to 684 bytes of the standard base64 alphabet
// with "=" padding and a length that is a multiple of four, then nothing but
// blanks. The decoded value is at most 512 bytes; the user is the bytes before
// the first ":" and must match the user name pattern; no ":" is CredBad.
// Another scheme or an empty header is CredNone. cred is the password bytes
// (the caller wipes them).
func BasicCredentials(header string) (user string, cred []byte, kind CredKind) {
	scheme, rest := splitScheme(header)
	if !equalFold(scheme, "Basic") {
		return "", nil, CredNone
	}
	i := 0
	for i < len(rest) && isBlank(rest[i]) {
		i++
	}
	if i == 0 {
		return "", nil, CredBad
	}
	j := i
	for j < len(rest) && !isBlank(rest[j]) {
		j++
	}
	tok := rest[i:j]
	for k := j; k < len(rest); k++ {
		if !isBlank(rest[k]) {
			return "", nil, CredBad
		}
	}
	if len(tok) == 0 || len(tok) > 684 || len(tok)%4 != 0 {
		return "", nil, CredBad
	}
	for k := 0; k < len(tok); k++ {
		c := tok[k]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=') {
			return "", nil, CredBad
		}
	}
	dec := make([]byte, base64.StdEncoding.DecodedLen(len(tok)))
	n, err := base64.StdEncoding.Decode(dec, []byte(tok))
	if err != nil || n > MaxDecodedCred {
		clear(dec)
		return "", nil, CredBad
	}
	dec = dec[:n]
	c := bytes.IndexByte(dec, ':')
	if c < 0 || !userName(string(dec[:c])) {
		clear(dec)
		return "", nil, CredBad
	}
	user = string(dec[:c])
	cred = append([]byte(nil), dec[c+1:]...)
	clear(dec)
	return user, cred, CredOK
}

// AuthHash is the hash of a password: hex(HMAC-SHA256(key, user ":" password)).
func AuthHash(key []byte, user string, password []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(user))
	m.Write([]byte{':'})
	m.Write(password)
	return hex.EncodeToString(m.Sum(nil))
}

// VerifyBasic reports whether the user and password match the record. The
// comparison of the hash is constant time and an unknown user costs the same
// work as a wrong password.
func VerifyBasic(rec AuthRecord, user string, cred []byte) bool {
	key, err := hex.DecodeString(rec.Key)
	if err != nil || len(key) != 32 {
		return false
	}
	got := []byte(AuthHash(key, user, cred))
	want := make([]byte, len(got)) // a hash no password gives
	found := 0
	for _, u := range rec.Users {
		if len(u.Hash) == len(got) && subtle.ConstantTimeCompare([]byte(u.Name), []byte(user)) == 1 {
			copy(want, u.Hash)
			found = 1
		}
	}
	return subtle.ConstantTimeCompare(got, want)&found == 1
}

// CheckPassword checks a password secret: 16 to 256 bytes of UTF-8 without a
// byte under 0x20 or 0x7F. The error never holds the value.
func CheckPassword(p []byte) error {
	switch {
	case len(p) < MinPassword:
		return fmt.Errorf("must be at least %d bytes", MinPassword)
	case len(p) > MaxPassword:
		return fmt.Errorf("must be at most %d bytes", MaxPassword)
	case !utf8.Valid(p):
		return errors.New("must be valid UTF-8")
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return errors.New("must not hold a control character")
		}
	}
	return nil
}

// PasswordWeak reports a password that is shorter than 24 bytes or has fewer
// than three of the classes lower case, upper case, digit and other. It is a
// warning, never a refusal.
func PasswordWeak(p []byte) bool {
	if len(p) < StrongPassword {
		return true
	}
	var lower, upper, digit, other bool
	for _, c := range p {
		switch {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, b := range [...]bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	return n < 3
}

// SecretRef reads a value that is exactly "${secret.NAME}" with a valid secret
// name (a letter or underscore, then letters, digits and underscores, at most
// 256 bytes).
func SecretRef(v string) (name string, ok bool) {
	const pre, suf = "${secret.", "}"
	if len(v) <= len(pre)+len(suf) || v[:len(pre)] != pre || v[len(v)-1:] != suf {
		return "", false
	}
	name = v[len(pre) : len(v)-1]
	if len(name) > 256 {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return "", false
		}
	}
	return name, true
}

// userName: [A-Za-z0-9._-]{1,32}.
func userName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// realmText: [A-Za-z0-9 ._-]{1,64}.
func realmText(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == ' ' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// lowerHex reports exactly n lower-case hex digits.
func lowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// idOf reports prefix and 16 lower-case hex digits.
func idOf(prefix, s string) bool {
	return len(s) == len(prefix)+16 && s[:len(prefix)] == prefix && lowerHex(s[len(prefix):], 16)
}

func checkBasicAuth(b *BasicAuth) []Problem {
	var ps []Problem
	add := func(field, format string, args ...any) {
		ps = append(ps, Problem{Field: field, Text: fmt.Sprintf(format, args...)})
	}
	if b.Off {
		if b.Realm != "" || len(b.Users) > 0 {
			add("basic_auth", "false cannot hold a realm or users")
		}
		return ps
	}
	if b.Realm != "" && !realmText(b.Realm) {
		add("basic_auth.realm", "must be 1 to 64 letters, digits, blanks, dots, underscores or hyphens")
	}
	switch n := len(b.Users); {
	case n == 0:
		add("basic_auth.users", "needs 1 to %d users (or write basic_auth = false)", MaxUsers)
	case n > MaxUsers:
		add("basic_auth.users", "has %d users; at most %d", n, MaxUsers)
	}
	for _, name := range sortedKeys(b.Users) {
		field := "basic_auth.users." + clip(name)
		if !userName(name) {
			add("basic_auth.users", "%q is not a user name (letters, digits, dots, underscores and hyphens, 1 to 32)", clip(name))
			continue
		}
		if _, ok := SecretRef(b.Users[name]); !ok {
			add(field, "must be exactly one ${secret.NAME} with a valid secret name")
		}
	}
	return ps
}

// CheckAuth checks an auth record of the wire; the plugins run it on every
// record. Problems never hold the key or a hash.
func CheckAuth(a AuthRecord) []Problem {
	var ps []Problem
	add := func(field, text string) { ps = append(ps, Problem{Field: field, Text: text}) }
	if !idOf("a-", a.ID) {
		add("auth.id", `must be "a-" and 16 lower-case hex digits`)
	}
	if !realmText(a.Realm) {
		add("auth.realm", "must be 1 to 64 letters, digits, blanks, dots, underscores or hyphens")
	}
	if !lowerHex(a.Key, 64) {
		add("auth.key", "must be 64 lower-case hex digits")
	}
	if len(a.Users) > MaxUsers {
		add("auth.users", fmt.Sprintf("has %d users; at most %d", len(a.Users), MaxUsers))
	}
	for i, u := range a.Users {
		if i >= MaxUsers {
			break
		}
		if !userName(u.Name) {
			add("auth.users", "a user name is not valid")
		}
		if !lowerHex(u.Hash, 64) {
			add("auth.users", "a hash is not 64 lower-case hex digits")
		}
		if i > 0 && u.Name <= a.Users[i-1].Name {
			add("auth.users", "must be sorted by name, each name once")
		}
	}
	if b, err := json.Marshal(a); err != nil || len(b) > MaxAuthRecordBytes {
		add("auth", fmt.Sprintf("the record is over %d bytes in wire form", MaxAuthRecordBytes))
	}
	return ps
}
