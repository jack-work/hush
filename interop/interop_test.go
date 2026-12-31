package interop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	gobundle "github.com/spiffe/go-spiffe/v2/bundle/spiffebundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/ca"
	hushid "github.com/jack-work/hush/spiffeid"
)

func TestGoSpiffeAcceptsWhatHushIssues(t *testing.T) {
	now := time.Now()
	_, root, _ := ed25519.GenerateKey(rand.Reader)
	rc, err := ca.RootCert("example", root)
	if err != nil {
		t.Fatal(err)
	}
	_, inter, _ := ed25519.GenerateKey(rand.Reader)
	ic, err := ca.IssueIntermediate(root, rc, "example", "alpha", inter.Public(), now, ca.IntermediateTTL)
	if err != nil {
		t.Fatal(err)
	}
	jwtKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid, _ := ca.JWTKeyID("alpha", &jwtKey.PublicKey)
	raw, err := (&bundle.Bundle{TrustDomain: "example", Sequence: 1, X509Authorities: []*x509.Certificate{rc},
		JWTAuthorities: map[string]crypto.PublicKey{kid: &jwtKey.PublicKey}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	td := spiffeid.RequireTrustDomainFromString("example")
	gb, err := gobundle.Parse(td, raw)
	if err != nil {
		t.Fatalf("go-spiffe refuses hush's bundle: %v", err)
	}

	id, _ := hushid.Parse("spiffe://example/node/alpha/figaro/abc")
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	leaf, err := ca.IssueX509SVID(inter, ic, id, pub, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := x509svid.Verify([]*x509.Certificate{leaf, ic}, gb)
	if err != nil {
		t.Fatalf("go-spiffe refuses hush's X.509-SVID: %v", err)
	}
	if got.String() != id.String() {
		t.Fatalf("go-spiffe reads %s", got)
	}

	tok, _, err := ca.IssueJWTSVID(jwtKey, kid, id, []string{"alpha"}, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	js, err := jwtsvid.ParseAndValidate(tok, gb, []string{"alpha"})
	if err != nil {
		t.Fatalf("go-spiffe refuses hush's JWT-SVID: %v", err)
	}
	if js.ID.String() != id.String() {
		t.Fatalf("go-spiffe reads %s", js.ID)
	}
}

func TestGoSpiffeAcceptsANodeUnderACAThatExisted(t *testing.T) {
	now := time.Now()
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	sign := func(c, parent *x509.Certificate, pub crypto.PublicKey, by crypto.Signer) *x509.Certificate {
		c.SerialNumber, c.NotBefore, c.NotAfter = big.NewInt(now.UnixNano()), now.Add(-time.Hour), now.Add(24*time.Hour)
		c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		if parent == nil {
			parent = c
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, by)
		if err != nil {
			t.Fatal(err)
		}
		out, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, key := range map[string]crypto.Signer{"P-256": p256, "P-384": p384, "RSA": r2048, "Ed25519": ed} {
		root := sign(&x509.Certificate{Subject: pkix.Name{CommonName: "Root"}}, nil, key.Public(), key)
		issuing := sign(&x509.Certificate{Subject: pkix.Name{CommonName: "Issuing"}}, root, key.Public(), key)
		_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
		req, err := ca.NodeRequest("example", "alpha", nodeKey)
		if err != nil {
			t.Fatal(err)
		}
		node := sign(&x509.Certificate{Subject: req.Subject, MaxPathLenZero: true, PermittedURIDomains: []string{"example"}}, issuing, req.PublicKey, key)
		if _, err := ca.CheckNodeChain("example", "alpha", []*x509.Certificate{node, issuing}, []*x509.Certificate{root}, now); err != nil {
			t.Fatal(err)
		}
		_, rootKey, _ := ed25519.GenerateKey(rand.Reader)
		before, err := ca.RootCert("example", rootKey)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := (&bundle.Bundle{TrustDomain: "example", Sequence: 1, X509Authorities: []*x509.Certificate{before, root}}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		gb, err := gobundle.Parse(spiffeid.RequireTrustDomainFromString("example"), raw)
		if err != nil {
			t.Fatalf("%s: go-spiffe refuses the bundle: %v", name, err)
		}
		if n := len(gb.X509Authorities()); n != 2 {
			t.Fatalf("%s: go-spiffe reads %d roots", name, n)
		}
		id, _ := hushid.Parse("spiffe://example/node/alpha/figaro/abc")
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		leaf, err := ca.IssueX509SVID(nodeKey, node, id, pub, now, 0)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := x509svid.Verify([]*x509.Certificate{leaf, node, issuing}, gb)
		if err != nil || got.String() != id.String() {
			t.Errorf("%s: go-spiffe reads %s: %v", name, got, err)
		}
	}
}
