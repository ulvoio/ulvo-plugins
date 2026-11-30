package sdktest

import (
	"context"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func counterLineOf(id string) sdk.ProxyLine {
	return sdk.ProxyLine{ID: id, Counters: &sdk.RouteCounters{Status: make([]uint64, sdk.StatusClasses), Latency: make([]uint64, sdk.LatencyBuckets)}}
}

func proxyLineOf() sdk.ProxyLine {
	return sdk.ProxyLine{Proxy: &sdk.ProxyCounters{Epoch: "e1", Unrouted: make([]uint64, sdk.StatusClasses), UnroutedBytes: make([]uint64, 2)}}
}

// The proxy line stands first in its call, before the counter lines.
func TestFakeCoreWantsTheProxyLineFirst(t *testing.T) {
	core, _ := stubCore(t)
	ctx := context.Background()
	if _, err := core.ProxyApply(ctx, sdk.ProxyTable{Routes: []sdk.ProxyRoute{{ID: "r-1"}}, Hosts: []sdk.ProxyHost{}}); err != nil {
		t.Fatal(err)
	}
	c := sdk.ClientFor(core.Dir())
	defer c.Close()
	if err := c.ProxyRequests(ctx, []sdk.ProxyLine{proxyLineOf(), counterLineOf("r-1")}); err != nil {
		t.Fatal(err)
	}
	if v := core.CounterViolations(); len(v) != 0 {
		t.Fatalf("proxy line first: %v", v)
	}
	if err := c.ProxyRequests(ctx, []sdk.ProxyLine{counterLineOf("r-1"), proxyLineOf()}); err != nil {
		t.Fatal(err)
	}
	if v := core.CounterViolations(); len(v) != 1 || !strings.Contains(v[0], "not first") {
		t.Fatalf("proxy line after a counter line: %v", v)
	}
}
