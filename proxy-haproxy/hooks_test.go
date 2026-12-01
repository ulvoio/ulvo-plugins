//go:build linux

package proxyhaproxy_test

import (
	"debug/buildinfo"
	"os"
	"strings"
	"testing"
)

// Round 15f-2: the fault hooks exist only in an adapter built with
// -tags podostest. The image's own adapter (PODOS_PROXY_EXE, built without the
// tag) has none, and the cases and tests that need one skip with a clear text
// instead of failing. The tag is read from the build information of the
// binary, which a stripped binary keeps.

func exeHasHooks(exe string) bool {
	bi, err := buildinfo.ReadFile(exe)
	if err != nil {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-tags" && strings.Contains(","+s.Value+",", ",podostest,") {
			return true
		}
	}
	return false
}

// needHooks skips the test when the adapter under test is a product build.
func needHooks(t testing.TB) {
	t.Helper()
	if exe := os.Getenv("PODOS_PROXY_EXE"); exe != "" && !exeHasHooks(exe) {
		t.Skip("this test needs the fault hooks of a test build (-tags podostest); the adapter at PODOS_PROXY_EXE is a product build and has none")
	}
}

// TestHardeningNoFaultHooksInTheImage: the adapter of a released image never
// holds the fault hooks (testhooks.go has the empty stubs without the tag).
// With PODOS_PROXY_EXE set (the image's own adapter) the build information says
// so; PODOS_EXPECT_HOOKS=1 names the one run of CI that tests a build with the
// tag, where the hooks must be there (or the fault cases would all skip).
func TestHardeningNoFaultHooksInTheImage(t *testing.T) {
	exe := os.Getenv("PODOS_PROXY_EXE")
	if exe == "" {
		t.Skip("PODOS_PROXY_EXE is not set: the adapter is built by the test, with the tag")
	}
	has := exeHasHooks(exe)
	switch {
	case os.Getenv("PODOS_EXPECT_HOOKS") == "1" && !has:
		t.Errorf("%s was built without -tags podostest, but this run is for the fault cases", exe)
	case os.Getenv("PODOS_EXPECT_HOOKS") != "1" && has:
		t.Errorf("%s holds the fault hooks (-tags podostest): a product build must not", exe)
	}
}
