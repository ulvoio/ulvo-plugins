package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/ulvoio/ulvo-plugins/sdk"
)

// Round 14h: the bucket for the server's backups (design note
// stage-14h-r2-backups.md); the hook storage/ensure (sdk.StorageProvider).
// The seams that call this file are in plugin.go and actions.go; the bucket's
// name is in edgenames.go.
//
// The plugin makes ONE bucket and answers its name and the token's id. It
// never answers an endpoint or a secret (the review's 1: the core builds them
// from its own data), never deletes a bucket and never touches another name.

// bucketPattern is a backup bucket of any server id.
var bucketPattern = regexp.MustCompile(`^ulvo-[0-9a-f]{32}-backup$`)

// R2 error codes (UNCONFIRMED against the real API, see fakecf/r2.go).
const (
	codeBucketMissing = 10006
	codeBucketExists  = 10004
	codeR2NotEnabled  = 10042
)

func r2Path(account, rest string) string {
	return "/accounts/" + url.PathEscape(account) + "/r2/buckets" + rest
}

// tokenID is the token's id (GET /user/tokens/verify; an account-owned token
// is verified through its account): the access key of R2's S3 face.
func (c *apiClient) tokenID(ctx context.Context, account string) (string, error) {
	id, err := c.tokenIDAt(ctx, "/user/tokens/verify")
	if err != nil && account != "" && (isStatus(err, 401) || isStatus(err, 403)) {
		if id2, err2 := c.tokenIDAt(ctx, "/accounts/"+url.PathEscape(account)+"/tokens/verify"); err2 == nil {
			return id2, nil
		}
	}
	return id, err
}

func (c *apiClient) tokenIDAt(ctx context.Context, path string) (string, error) {
	env, err := c.call(ctx, "token verify", http.MethodGet, path, nil, nil)
	if err != nil {
		return "", err
	}
	var r struct {
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if json.Unmarshal(env.Result, &r) != nil || r.Status != "active" || r.ID == "" {
		return "", &apiError{Op: "token verify", Status: 200, Msg: "the token is not active or has no id"}
	}
	return r.ID, nil
}

// ensureBucket gets the bucket by its name and makes it when it is absent.
// A bucket that exists already (also made in between) is the same answer.
func (c *apiClient) ensureBucket(ctx context.Context, account, name string) error {
	_, err := c.call(ctx, "get bucket", http.MethodGet, r2Path(account, "/"+url.PathEscape(name)), nil, nil)
	if err == nil {
		return nil
	}
	if !isStatus(err, 404) && !isCode(err, codeBucketMissing) {
		return err
	}
	_, err = c.call(ctx, "create bucket", http.MethodPost, r2Path(account, ""), nil, map[string]string{"name": name})
	if err != nil && !isCode(err, codeBucketExists) {
		return err
	}
	return nil
}

// r2Refusal turns an error of the bucket calls into the sentence the person
// reads: which permission is missing, or that R2 must be switched on.
func r2Refusal(err error) string {
	switch {
	case isCode(err, codeR2NotEnabled):
		return "R2 is not switched on in this Cloudflare account: enable R2 in the dashboard (Cloudflare may ask for payment details), then run this again"
	case forbidden(err):
		return fmt.Sprintf("the token cannot use R2: it needs the permission %s (create a new token or widen the one in use, then run 'ulvo cloudflare connect' again)", permR2)
	}
	return err.Error()
}

// EnsureStorage makes the bucket backupBucket() when it is absent (never
// another, never a delete) and answers it with the token's id (GET
// /user/tokens/verify). The secret never crosses this hook (the review's 1).
// It takes p.mu.
func (p *plugin) EnsureStorage(ctx context.Context, r sdk.StorageRequest) (sdk.StorageAnswer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fail := func(format string, a ...any) (sdk.StorageAnswer, error) {
		return sdk.StorageAnswer{Bucket: r.Bucket, Error: clean(fmt.Sprintf(format, a...), p.token)}, nil
	}
	switch {
	case p.api == nil:
		return fail("this run has no token: use connect with the token again")
	case p.accountID == "":
		return fail("the connection has no account id: run connect again")
	case r.Bucket != p.backupBucket() || r.ServerID != p.serverID:
		return fail("only this server's backup bucket is made here")
	}
	id, err := p.api.tokenID(ctx, p.accountID)
	if err != nil {
		return fail("%s", r2Refusal(err))
	}
	if err := p.api.ensureBucket(ctx, p.accountID, r.Bucket); err != nil {
		return fail("%s", r2Refusal(err))
	}
	return sdk.StorageAnswer{Bucket: r.Bucket, AccessKey: id}, nil
}

// statusBackupR2 writes the bucket's line of the action status.
func (p *plugin) statusBackupR2(out sdk.LineWriter) {
	if p.serverID == "" {
		return
	}
	_ = p.say(out, "backup bucket for 'ulvo cloudflare backup on': %s (needs %s)", p.backupBucket(), permR2)
}

// leftoverBuckets lists buckets "ulvo-<another server id>-backup" (a restored
// server's old one, section 4). Nothing is removed.
func (p *plugin) leftoverBuckets(ctx context.Context, say func(format string, a ...any)) {
	if p.api == nil || p.accountID == "" {
		return
	}
	env, err := p.api.call(ctx, "list buckets", http.MethodGet, r2Path(p.accountID, ""), url.Values{"per_page": {"100"}}, nil)
	if err != nil {
		return // a token without R2 has none to show
	}
	var r struct {
		Buckets []struct {
			Name string `json:"name"`
		} `json:"buckets"`
	}
	if json.Unmarshal(env.Result, &r) != nil {
		return
	}
	for _, b := range r.Buckets {
		if bucketPattern.MatchString(b.Name) && b.Name != p.backupBucket() {
			say("leftover backup bucket of another server id: %s; not removed", b.Name)
		}
	}
}
