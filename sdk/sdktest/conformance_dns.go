package sdktest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

// --- dns ---

func norm(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

func unquote(s string) string { return strings.Trim(s, `"`) }

// find returns the provider records with this name and type.
func find(recs []ProviderRecord, name, typ string) []ProviderRecord {
	var out []ProviderRecord
	for _, r := range recs {
		if norm(r.Name) == norm(name) && strings.EqualFold(r.Type, typ) {
			out = append(out, r)
		}
	}
	return out
}

func values(recs []ProviderRecord) []string {
	var out []string
	for _, r := range recs {
		out = append(out, unquote(r.Value))
	}
	slices.Sort(out)
	return out
}

// zoneHost is label.zone without the trailing dot (the form of a host).
func zoneHost(zone, label string) string {
	zone = strings.TrimSuffix(zone, ".")
	if label == "" {
		return zone
	}
	return label + "." + zone
}

// challenge builds what the core sends: the name under _acme-challenge. of
// the host's base name and a value of 43 characters of base64url.
func challenge(host, seed string) sdk.DNSChallenge {
	sum := sha256.Sum256([]byte(seed))
	return sdk.DNSChallenge{
		Host:  host,
		FQDN:  sdk.ChallengePrefix + strings.TrimPrefix(host, "*."),
		Value: base64.RawURLEncoding.EncodeToString(sum[:]),
	}
}

func (tg Target) testDNS(t testing.TB, run runner) {
	run(t, "present_keeps_second_value_and_repeats", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		c1, c2 := challenge(zoneHost(fx.Zone, "app"), "one"), challenge(zoneHost(fx.Zone, "app"), "two")
		for _, c := range []sdk.DNSChallenge{c1, c2, c1, c2} {
			if err := e.core.DNSPresent(ctx, c); err != nil {
				t.Fatalf("present %s: %v", c.Value, err)
			}
		}
		want := []string{c1.Value, c2.Value}
		slices.Sort(want)
		if got := values(find(fx.Records(), c1.FQDN, "TXT")); !slices.Equal(got, want) {
			t.Errorf("TXT values of %s after two values and two repeats: %v; want exactly %v", c1.FQDN, got, want)
		}
	})
	run(t, "wildcard_challenge_is_for_the_base_name", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		c := challenge("*."+zoneHost(fx.Zone, "app"), "wild")
		if err := e.core.DNSPresent(ctx, c); err != nil {
			t.Fatalf("present for a wildcard host: %v", err)
		}
		if got := values(find(fx.Records(), c.FQDN, "TXT")); !slices.Equal(got, []string{c.Value}) {
			t.Errorf("TXT values of %s: %v; want %v", c.FQDN, got, c.Value)
		}
		if err := e.core.DNSCleanup(ctx, c); err != nil {
			t.Fatalf("cleanup for a wildcard host: %v", err)
		}
		if got := find(fx.Records(), c.FQDN, "TXT"); len(got) != 0 {
			t.Errorf("the record is still there after cleanup: %v", got)
		}
	})
	run(t, "cleanup_removes_exactly_this_value_and_missing_succeeds", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		host := zoneHost(fx.Zone, "app")
		c1, c2 := challenge(host, "one"), challenge(host, "two")
		for _, c := range []sdk.DNSChallenge{c1, c2} {
			if err := e.core.DNSPresent(ctx, c); err != nil {
				t.Fatalf("present: %v", err)
			}
		}
		if err := e.core.DNSCleanup(ctx, c1); err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		if got := values(find(fx.Records(), c1.FQDN, "TXT")); !slices.Equal(got, []string{c2.Value}) {
			t.Errorf("after cleanup of the first value the TXT values are %v; want only the second", got)
		}
		if err := e.core.DNSCleanup(ctx, c1); err != nil {
			t.Errorf("repeat of cleanup: %v", err)
		}
		if err := e.core.DNSCleanup(ctx, challenge(zoneHost(fx.Zone, "never-existed"), "nothing")); err != nil {
			t.Errorf("cleanup of a missing object must succeed: %v", err)
		}
		if got := values(find(fx.Records(), c1.FQDN, "TXT")); !slices.Equal(got, []string{c2.Value}) {
			t.Errorf("repeat and missing cleanups changed the TXT values to %v", got)
		}
	})
	run(t, "cleanup_leaves_unmarked_records_alone", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		c := challenge(zoneHost(fx.Zone, "app"), "theirs")
		fx.Seed(ProviderRecord{Name: c.FQDN, Type: "TXT", Value: c.Value})
		if err := e.core.DNSCleanup(ctx, c); err != nil {
			t.Fatalf("cleanup: %v", err)
		}
		if got := find(fx.Records(), c.FQDN, "TXT"); len(got) != 1 || unquote(got[0].Value) != c.Value {
			t.Errorf("cleanup removed a record Podos did not make: %v", got)
		}
	})
	run(t, "cleanup_in_no_zone_succeeds", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		if err := e.core.DNSCleanup(testCtx(t), challenge("app.no-such-zone.invalid", "x")); err != nil {
			t.Errorf("cleanup of a name in no zone must succeed (section 7.2): %v", err)
		}
	})
	run(t, "name_in_no_zone_is_not_applicable", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		c := challenge("app.no-such-zone.invalid", "x")
		expectCode(t, "present in no zone", e.core.DNSPresent(ctx, c), sdk.CodeNotApplicable)
		if len(find(fx.Records(), c.FQDN, "TXT")) != 0 {
			t.Error("a record was created for a name in no zone")
		}
	})
	run(t, "malformed_challenge_is_invalid", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx, fx := testCtx(t), e.inst.DNS
		good := challenge(zoneHost(fx.Zone, "app"), "x")
		bad := map[string]sdk.DNSChallenge{
			"fqdn without the prefix":  {Host: good.Host, FQDN: "app." + strings.TrimSuffix(fx.Zone, "."), Value: good.Value},
			"fqdn with a trailing dot": {Host: good.Host, FQDN: good.FQDN + ".", Value: good.Value},
			"fqdn of a wildcard":       {Host: good.Host, FQDN: sdk.ChallengePrefix + "*." + good.Host, Value: good.Value},
			"value too short":          {Host: good.Host, FQDN: good.FQDN, Value: good.Value[:42]},
			"value not base64url":      {Host: good.Host, FQDN: good.FQDN, Value: good.Value[:42] + "+"},
			"no host":                  {FQDN: good.FQDN, Value: good.Value},
			"host with a space":        {Host: "a b." + good.Host, FQDN: good.FQDN, Value: good.Value},
		}
		for name, c := range bad {
			expectCode(t, "present, "+name, e.core.DNSPresent(ctx, c), sdk.CodeInvalid)
			expectCode(t, "cleanup, "+name, e.core.DNSCleanup(ctx, c), sdk.CodeInvalid)
		}
		if n := len(fx.Records()); n != 0 {
			t.Errorf("%d records were created for malformed challenges", n)
		}
	})
}

// --- certificates ---

// newCSR makes a request for a fresh P-256 key with these DNS names.
func newCSR(names ...string) (string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
	}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// certHost is the host the plugin signs for.
func (tg Target) certHost(inst Instance) string {
	if inst.Certificates != nil && inst.Certificates.Host != "" {
		return inst.Certificates.Host
	}
	return "app.example.com"
}

// certRefused is a host the plugin must refuse to sign for.
func (tg Target) certRefused(inst Instance) string {
	if inst.Certificates != nil && inst.Certificates.Refused != "" {
		return inst.Certificates.Refused
	}
	return "app.no-such-zone.invalid"
}

func (tg Target) testCertificates(t testing.TB, run runner) {
	run(t, "sign_and_repeat", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx := testCtx(t)
		host := tg.certHost(e.inst)
		csr, err := newCSR(host)
		if err != nil {
			t.Fatal(err)
		}
		req := sdk.SignRequest{Host: host, CSRPEM: csr}
		for i := 0; i < 2; i++ { // the second call repeats the request
			res, err := e.core.Sign(ctx, req)
			if err != nil {
				t.Fatalf("sign #%d: %v", i, err)
			}
			blk, _ := pem.Decode([]byte(res.ChainPEM))
			if blk == nil || blk.Type != "CERTIFICATE" {
				t.Errorf("sign #%d: chain_pem holds no PEM certificate", i)
			}
			if len(res.ChainPEM) > sdk.MaxChainBytes {
				t.Errorf("sign #%d: chain_pem has %d bytes; the limit is %d", i, len(res.ChainPEM), sdk.MaxChainBytes)
			}
		}
	})
	run(t, "sign_refuses_a_name_it_does_not_serve", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		host := tg.certRefused(e.inst)
		csr, err := newCSR(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.core.Sign(testCtx(t), sdk.SignRequest{Host: host, CSRPEM: csr})
		expectCode(t, "sign for "+host, err, sdk.CodeNotApplicable)
	})
	run(t, "sign_refuses_a_bad_request", func(t testing.TB) {
		e := tg.newEnv(t, nil)
		ctx := testCtx(t)
		host := tg.certHost(e.inst)
		one, _ := newCSR(host)
		other, _ := newCSR("other." + host)
		two, _ := newCSR(host, "other."+host)
		bad := map[string]string{
			"a request for another name":   other,
			"a request for two names":      two,
			"two requests":                 one + one,
			"not a request":                "garbage",
			"a request over the limit":     one + strings.Repeat("\n", sdk.MaxCSRBytes),
			"a certificate, not a request": strings.ReplaceAll(strings.ReplaceAll(one, "CERTIFICATE REQUEST", "CERTIFICATE"), "\n\n", "\n"),
		}
		for name, csr := range bad {
			_, err := e.core.Sign(ctx, sdk.SignRequest{Host: host, CSRPEM: csr})
			expectCode(t, "sign, "+name, err, sdk.CodeInvalid)
		}
		_, err := e.core.Sign(ctx, sdk.SignRequest{Host: "no host", CSRPEM: one})
		expectCode(t, "sign, a host that is not a name", err, sdk.CodeInvalid)
	})
}
