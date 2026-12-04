package sdk_test

import (
	"os"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// The tests run the plugin and a fake core as processes of one pid namespace,
// which the hook server refuses unless told (peerns.go).
func TestMain(m *testing.M) {
	os.Setenv(sdk.EnvSamePIDNamespace, "1")
	os.Exit(m.Run())
}
