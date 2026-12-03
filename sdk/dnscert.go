package sdk

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"regexp"
	"slices"
	"strings"
)

// The provider points "dns" and "certificates" (protocol 0.4). The types are
// the same as the core's providerwire package: names and JSON tags must not
// drift. The core calls dns/present and dns/cleanup only for a host it serves
// as "direct", and certificates/sign only for one it serves as "proxied".
const (
	HookDNSPresent       = "/hook/v0/dns/present"       // POST, 120 s
	HookDNSCleanup       = "/hook/v0/dns/cleanup"       // POST, 60 s
	HookCertificatesSign = "/hook/v0/certificates/sign" // POST, 60 s

	// MaxCSRBytes is the longest csr_pem the SDK passes to a plugin;
	// MaxChainBytes the longest chain_pem it lets a plugin answer.
	MaxCSRBytes   = 4 << 10
	MaxChainBytes = 16 << 10

	// ChallengePrefix starts the name of every challenge record.
	ChallengePrefix = "_acme-challenge."

	maxDNSName = 253
	maxLabel   = 63
)

// challengeValue is the SHA-256 of the key authorization in base64url, no
// padding: 43 characters.
var challengeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// validDNSName reports whether s is a name of letters, digits, hyphens and
// underscores in labels of 1 to 63 bytes, at most 253 bytes in all, with no
// trailing dot.
func validDNSName(s string) bool {
	if s == "" || len(s) > maxDNSName {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > maxLabel || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// validHost accepts a DNS name or "*." and a DNS name.
func validHost(s string) bool {
	return validDNSName(strings.TrimPrefix(s, "*."))
}

// checkChallenge validates the body of dns/present and dns/cleanup.
func checkChallenge(c DNSChallenge) error {
	if !validHost(c.Host) {
		return Errorf(CodeInvalid, "host must be a DNS name or * and a DNS name (at most %d bytes)", maxDNSName)
	}
	if !strings.HasPrefix(c.FQDN, ChallengePrefix) || !validDNSName(c.FQDN) {
		return Errorf(CodeInvalid, "fqdn must be a DNS name that starts with %s, with no trailing dot (at most %d bytes)", ChallengePrefix, maxDNSName)
	}
	if !challengeValue.MatchString(c.Value) {
		return Errorf(CodeInvalid, "value must be exactly 43 characters of base64url")
	}
	return nil
}

// checkSign validates the body of certificates/sign: a host, and one
// certificate request of at most MaxCSRBytes whose DNS names are exactly
// [host].
func checkSign(r SignRequest) error {
	if !validHost(r.Host) {
		return Errorf(CodeInvalid, "host must be a DNS name or * and a DNS name (at most %d bytes)", maxDNSName)
	}
	if r.CSRPEM == "" || len(r.CSRPEM) > MaxCSRBytes {
		return Errorf(CodeInvalid, "csr_pem is required (at most %d bytes)", MaxCSRBytes)
	}
	block, rest := pem.Decode([]byte(r.CSRPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return Errorf(CodeInvalid, "csr_pem must hold exactly one PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return Errorf(CodeInvalid, "csr_pem is not a valid certificate request")
	}
	if !slices.Equal(csr.DNSNames, []string{r.Host}) {
		return Errorf(CodeInvalid, "the certificate request must name exactly the host")
	}
	return nil
}
