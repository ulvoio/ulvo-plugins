package sdk

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// The point "login" (round 14e): a field of edge/converge. The types are the
// same as the core's providerwire package: names and JSON tags must not drift.

// Limits of a LoginWant.
const (
	MaxLoginName    = 200
	MaxLoginEntries = 50
)

// LoginWant is the login a host must have. Name is
// "project.environment.service"; Entries are "local@domain" or "@domain". The
// core checked both; the plugin checks them again before it uses them.
type LoginWant struct {
	Name    string   `json:"name"`
	Entries []string `json:"entries"`
}

// The states of EdgeAnswer.Login.
const (
	LoginOn      = "on"
	LoginPending = "pending"
	LoginRefused = "refused"
)

// LoginHashOf is the hex SHA-256 of a login: the name, then each entry in
// sorted order, each followed by a newline. A plugin answers it for the list
// it read back from the provider; the core compares it with its own.
func LoginHashOf(name string, entries []string) string {
	sorted := slices.Clone(entries)
	slices.Sort(sorted)
	h := sha256.New()
	h.Write([]byte(name + "\n"))
	for _, e := range sorted {
		h.Write([]byte(e + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}
