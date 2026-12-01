//go:build !podostest

package main

// A test build (go build -tags podostest, testhooks_on.go) has hooks for the
// conformance cases that need a failure on demand. A product build has none of
// them, in the binary or in the route.js it runs: these are the empty stubs.

// hookedRouteJS returns the text of route.js to run: in a product build the
// embedded text as it is, which holds the marker comments of the hooks and no
// hook.
func hookedRouteJS(src []byte) []byte { return src }

// hooksBuilt tells the tests which build they run in.
const hooksBuilt = false

// testFailAuthNext says whether the next push of records fails (never).
func testFailAuthNext(dir string) bool { return false }
