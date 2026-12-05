package main

import (
	"fmt"
	"testing"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// A token with more zones than maxScanZones and a host in none of the first
// ones: the look for a new zone compared the fresh list with the cut one, the
// lengths never agreed, and the converge called itself until the stack ended
// (found in the fix round of 14g). The host is answered "outside", once.
func TestAHostOutsideWithMoreZonesThanAreScannedIsAnsweredOnce(t *testing.T) {
	e := offEnv(t, "a0.example")
	for i := 1; i < maxScanZones+5; i++ {
		e.fake.AddZone(fmt.Sprintf("a%d.example", i), "acct1")
	}
	got := e.convergeAt(serverAddr, "app.zzz-not-ours.example")
	wantAnswer(t, got, 0, sdk.EdgeKindOutside, "")
}
