package adapter

import (
	"slices"
	"testing"

	"github.com/podos-org/podos-plugins/internal/adapter/pathrule"
	"github.com/podos-org/podos-plugins/sdk"
)

// Every response timeout over 300 is the long timeout (round 15f-2, fix): it
// names the feature, and without max_requests the route is refused, whatever
// tier a proxy would round it to.
func TestFeatureOfEveryTimeoutOver300IsLong(t *testing.T) {
	for _, n := range []int{0, 1, 30, 60, 300} {
		for _, p := range FeatureOf(pathrule.Fields{}, n) {
			t.Errorf("timeout %d names %v, want no feature", n, p)
		}
	}
	for _, n := range []int{301, 600, 1800, 3599, 3600} {
		got := FeatureOf(pathrule.Fields{}, n)
		if len(got) != 1 || got[0][1] != sdk.FeatureLongTimeout {
			t.Errorf("timeout %d: FeatureOf = %v, want the long timeout", n, got)
		}
	}
}

func TestSplitRulesRefusesLongTimeoutsByEveryValue(t *testing.T) {
	mk := func(n, mx int) sdk.ProxyRoute {
		r := sdk.ProxyRoute{ID: "r", Host: "a.test", Path: "/x", ResponseTimeoutSeconds: n, Backends: []sdk.ProxyBackend{{Addr: "127.0.0.1:1"}}}
		if mx > 0 {
			r.MaxRequests = &sdk.ProxyInFlight{ID: "r-0000000000000001", Requests: mx}
		}
		return r
	}
	refused := func(r sdk.ProxyRoute, declared []string) bool {
		got, err := SplitRulesWith(sdk.ProxyTable{Routes: []sdk.ProxyRoute{r}}, declared)
		return err == nil && len(got.Refused) == 1 && got.Refused[0].Field != ""
	}
	for _, n := range []int{301, 900, 3599, 3600, 3601, 86400, -1} {
		if !refused(mk(n, 0), pathrule.Features) {
			t.Errorf("timeout %d without max_requests is not refused", n)
		}
	}
	for _, n := range []int{0, 1, 30, 300} {
		if refused(mk(n, 0), pathrule.Features) {
			t.Errorf("timeout %d without max_requests is refused", n)
		}
	}
	for _, n := range []int{301, 1800, 3600} {
		if refused(mk(n, 5), pathrule.Features) {
			t.Errorf("timeout %d with max_requests 5 is refused", n)
		}
		// a plugin without the feature closes the route
		wo := slices.DeleteFunc(slices.Clone(pathrule.Features), func(s string) bool { return s == sdk.FeatureLongTimeout })
		if !refused(mk(n, 5), wo) {
			t.Errorf("timeout %d: a plugin without long_timeout does not close the route", n)
		}
	}
	if refused(mk(3601, 5), pathrule.Features) == false {
		t.Errorf("a timeout over 3600 is accepted")
	}
}
