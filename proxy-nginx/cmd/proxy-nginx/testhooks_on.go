//go:build podostest

package main

import (
	"bytes"
	"os"
	"path/filepath"
)

// The test build: the conformance test (ProxyTestControl) switches a failure
// on by a file in the plugin directory or a key in the hosts dictionary;
// nothing in a product build reads them.

const hooksBuilt = true

// testFailAuthFile is the flag file of the test build: the next push of
// records fails once when it exists (FailNextAuthWrite creates it).
const testFailAuthFile = "fail-auth-next"

func testFailAuthNext(dir string) bool {
	return os.Remove(filepath.Join(dir, testFailAuthFile)) == nil
}

// hookDef is the hook of route.js: a key of the hosts dictionary makes the
// step throw an exception with the key's text.
const hookDef = `function hook(key) {
  if (ngx.shared.hosts.get(key) !== undefined) { throw new Error(ngx.shared.hosts.get(key)); }
}`

// hookedRouteJS puts the hooks in the places the marker comments of route.js
// name.
func hookedRouteJS(src []byte) []byte {
	for _, r := range [][2]string{
		{"/*H def*/", hookDef},
		{"/*H throw*/", "hook(' throw');"},
		{"/*H lose*/", "hook(' lose');"},
	} {
		src = bytes.ReplaceAll(src, []byte(r[0]), []byte(r[1]))
	}
	return src
}
