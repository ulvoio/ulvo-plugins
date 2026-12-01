//go:build !podostest

package main

import (
	"bytes"
	"testing"
)

// A product build (no -tags podostest) has no fault hook: the stubs do nothing
// and the script that runs is the embedded text as it is.
func TestProductBuildHasNoFaultHooks(t *testing.T) {
	if hooksBuilt {
		t.Error("hooksBuilt is true in a build without the tag podostest")
	}
	if testFailAuthNext(t.TempDir()) {
		t.Error("the auth write fails on demand in a product build")
	}
	if !bytes.Equal(hookedRouteJS(routeJS), routeJS) {
		t.Error("route.js is changed by a hook in a product build")
	}
}
