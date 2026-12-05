package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/ulvoio/ulvo-plugins/cloudflare/fakecf"
	"github.com/ulvoio/ulvo-plugins/sdk"
)

const r2Account = "0123456789abcdef0123456789abcdef"

var r2Bucket = "ulvo-" + testServerID + "-backup"

// ensure calls the hook the way the core does, through the SDK's server.
func (e *env) ensure(bucket, server string) (sdk.StorageAnswer, map[string]json.RawMessage) {
	e.t.Helper()
	body, _ := json.Marshal(sdk.StorageRequest{ServerID: server, Bucket: bucket})
	res, err := e.core.Raw(context.Background(), "POST", sdk.HookStorageEnsure, nil, body)
	if err != nil || res.Status != 200 {
		e.t.Fatalf("the hook: %v %+v", err, res)
	}
	var ans sdk.StorageAnswer
	var raw map[string]json.RawMessage
	if json.Unmarshal(res.Body, &ans) != nil || json.Unmarshal(res.Body, &raw) != nil {
		e.t.Fatalf("answer %s", res.Body)
	}
	return ans, raw
}

func r2Env(t *testing.T) *env {
	return newEnv(t, envOpts{settings: map[string]string{"account_id": r2Account}})
}

// The whole path against the fake: the bucket is made once, found the next
// time, the answer holds the name and the token's id and nothing else.
func TestEnsureStorageMakesTheBucketAndAnswersTheIDOnly(t *testing.T) {
	e := r2Env(t)
	ans, raw := e.ensure(r2Bucket, testServerID)
	if ans.Error != "" || ans.Bucket != r2Bucket || ans.AccessKey != e.fake.TokenID() {
		t.Fatalf("%+v", ans)
	}
	for k := range raw {
		if k != "bucket" && k != "access_key" {
			t.Errorf("the answer has the field %q: the secret and the endpoint are the core's", k)
		}
	}
	if got := e.fake.R2Buckets(r2Account); len(got) != 1 || got[0] != r2Bucket {
		t.Fatalf("buckets %v", got)
	}
	// A second call finds it (a get by name, no create, no list).
	before := len(e.fake.R2Calls())
	if again, _ := e.ensure(r2Bucket, testServerID); again != ans {
		t.Errorf("second answer %+v", again)
	}
	calls := e.fake.R2Calls()[before:]
	if len(calls) != 1 || !strings.HasPrefix(calls[0], "GET ") || !strings.HasSuffix(calls[0], "/buckets/"+r2Bucket) {
		t.Errorf("calls %v", calls)
	}
	for _, c := range e.fake.R2Calls() {
		if strings.HasPrefix(c, "DELETE") {
			t.Errorf("a delete: %s", c)
		}
	}
}

func TestEnsureStorageTouchesOnlyItsOwnBucket(t *testing.T) {
	e := r2Env(t)
	e.fake.R2Add(r2Account, "customer-data")
	for _, tc := range []struct{ bucket, server string }{
		{"customer-data", testServerID},
		{"ulvo-" + otherServer + "-backup", testServerID},
		{r2Bucket, otherServer},
	} {
		ans, _ := e.ensure(tc.bucket, tc.server)
		if ans.Error == "" || ans.AccessKey != "" {
			t.Errorf("%+v accepted: %+v", tc, ans)
		}
	}
	if got := e.fake.R2Buckets(r2Account); len(got) != 1 || got[0] != "customer-data" {
		t.Fatalf("buckets %v", got)
	}
	if n := len(e.fake.R2Calls()); n != 0 {
		t.Errorf("calls were made: %v", e.fake.R2Calls())
	}
}

func TestEnsureStorageSaysWhatIsMissing(t *testing.T) {
	t.Run("R2 not enabled", func(t *testing.T) {
		e := r2Env(t)
		e.fake.R2Disable(true)
		ans, _ := e.ensure(r2Bucket, testServerID)
		if !strings.Contains(ans.Error, "not switched on") || ans.AccessKey != "" {
			t.Fatalf("%+v", ans)
		}
	})
	t.Run("permission", func(t *testing.T) {
		e := r2Env(t)
		e.fake.Deny(fakecf.PermR2, true)
		ans, _ := e.ensure(r2Bucket, testServerID)
		if !strings.Contains(ans.Error, permR2) || ans.AccessKey != "" {
			t.Fatalf("%+v", ans)
		}
	})
	t.Run("no account id", func(t *testing.T) {
		e := newEnv(t, envOpts{})
		ans, _ := e.ensure(r2Bucket, testServerID)
		if !strings.Contains(ans.Error, "account id") {
			t.Fatalf("%+v", ans)
		}
	})
}

func TestEnsureStorageNeverShowsTheToken(t *testing.T) {
	e := r2Env(t)
	e.fake.R2Disable(true)
	ans, raw := e.ensure(r2Bucket, testServerID)
	if b, _ := json.Marshal(raw); strings.Contains(string(b), apiToken) || strings.Contains(ans.Error, apiToken) {
		t.Fatal("the token is in the answer")
	}
}

func TestLeftoverBucketsAreListedNotRemoved(t *testing.T) {
	e := r2Env(t)
	e.fake.R2Add(r2Account, "ulvo-"+otherServer+"-backup")
	e.fake.R2Add(r2Account, r2Bucket)
	e.fake.R2Add(r2Account, "ulvo-notanid-backup")
	var said []string
	e.p.mu.Lock()
	e.p.leftoverBuckets(context.Background(), func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	e.p.mu.Unlock()
	if len(said) != 1 || !strings.Contains(said[0], otherServer) {
		t.Fatalf("%v", said)
	}
	if n := len(e.fake.R2Buckets(r2Account)); n != 3 {
		t.Errorf("%d buckets: something was removed", n)
	}
}
