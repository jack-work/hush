package svid_test

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/svid"
)

func issuedByV0263(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "v0.26.3", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func certs(t *testing.T, raw []byte) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

// The files in testdata/v0.26.3 were made by the code of v0.26.3; they defend the frozen contracts.
func TestWhatV0263IssuedStillVerifiesAndItsBundleIsTheSameBytes(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	raw := issuedByV0263(t, "bundle.json")
	b, err := bundle.Parse("example", raw)
	if err != nil {
		t.Fatal(err)
	}
	again, err := b.Marshal()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatalf("the bundle changed: %v\n%s", err, again)
	}
	if root := certs(t, issuedByV0263(t, "root.pem")); !b.X509Authorities[0].Equal(root[0]) {
		t.Fatal("the bundle carries another root")
	}
	for name, want := range map[string]string{
		"node.pem": "spiffe://example/node/alpha",
		"svid.pem": "spiffe://example/node/alpha/unit/figaro.service",
	} {
		id, err := svid.VerifyX509(certs(t, issuedByV0263(t, name)), b, now)
		if err != nil || id.String() != want {
			t.Errorf("%s: %s %v", name, id, err)
		}
	}
	j, err := svid.VerifyJWT(string(issuedByV0263(t, "svid.jwt")), b, "beta", now)
	if err != nil || j.ID.String() != "spiffe://example/node/alpha/unit/figaro.service" {
		t.Errorf("svid.jwt: %s %v", j.ID, err)
	}
}
