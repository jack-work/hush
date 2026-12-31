package ca_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/ca"
	"github.com/jack-work/hush/svid"
)

type authority struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func key(t *testing.T, kind string) crypto.Signer {
	t.Helper()
	var k crypto.Signer
	var err error
	switch kind {
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		k, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024)
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa3072":
		k, err = rsa.GenerateKey(rand.Reader, 3072)
	default:
		t.Fatalf("no key kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t *testing.T, by *authority, k crypto.Signer, edit func(*x509.Certificate)) *authority {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	edit(tmpl)
	parent, signer := tmpl, k
	if by != nil {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, k.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{c, k}
}

func named(cn string) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.Subject = pkix.Name{Organization: []string{"Site"}, CommonName: cn} }
}

func nodeShape(node string) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.Subject = pkix.Name{Organization: []string{"Site"}, CommonName: "hush " + node, SerialNumber: node}
		c.MaxPathLen, c.MaxPathLenZero = 0, true
		c.PermittedURIDomains = []string{"example"}
	}
}

func with(edits ...func(*x509.Certificate)) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		for _, e := range edits {
			e(c)
		}
	}
}

func bundleOf(t *testing.T, roots ...*authority) *bundle.Bundle {
	t.Helper()
	in := &bundle.Bundle{TrustDomain: "example", Sequence: 1}
	for _, r := range roots {
		in.X509Authorities = append(in.X509Authorities, r.cert)
	}
	raw, err := in.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := bundle.Parse("example", raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func chainOf(as ...*authority) []*x509.Certificate {
	var out []*x509.Certificate
	for _, a := range as {
		out = append(out, a.cert)
	}
	return out
}

func leafUnder(t *testing.T, by *authority, uri string) *authority {
	t.Helper()
	return sign(t, by, key(t, "ed25519"), func(c *x509.Certificate) {
		c.IsCA, c.MaxPathLen, c.KeyUsage = false, 0, x509.KeyUsageDigitalSignature
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		u, _ := url.Parse(uri)
		c.URIs = []*url.URL{u}
	})
}

func TestANodeUnderEachKindOfCAVerifies(t *testing.T) {
	for _, kind := range []string{"ed25519", "p256", "p384", "rsa2048", "rsa3072"} {
		for _, between := range []int{0, 1, 3} {
			root := sign(t, nil, key(t, kind), named("Root"))
			above, chain := root, []*authority(nil)
			for i := range between {
				above = sign(t, above, key(t, kind), named("Issuing "+string(rune('A'+i))))
				chain = append([]*authority{above}, chain...)
			}
			for _, nodeKind := range []string{"ed25519", "p256", "p384"} {
				nodeKey := key(t, nodeKind)
				req, err := ca.NodeRequest("example", "alpha", nodeKey)
				if err != nil {
					t.Fatal(err)
				}
				node := sign(t, above, nodeKey, with(nodeShape("alpha"), func(c *x509.Certificate) { c.Subject = req.Subject }))
				certs := chainOf(append([]*authority{node}, chain...)...)
				path, err := ca.CheckNodeChain("example", "alpha", certs, chainOf(root), now)
				if err != nil || len(path) != between+2 {
					t.Fatalf("%s, %d between, node %s: path of %d, %v", kind, between, nodeKind, len(path), err)
				}
				leaf, err := ca.IssueX509SVID(nodeKey, node.cert, id(t, "spiffe://example/node/alpha/unit/a.service"), edKey(), now, 0)
				if err != nil {
					t.Fatal(err)
				}
				got, err := svid.VerifyX509(append([]*x509.Certificate{leaf}, certs...), bundleOf(t, root), now)
				if err != nil || got.String() != "spiffe://example/node/alpha/unit/a.service" {
					t.Errorf("%s, %d between, node %s: %s %v", kind, between, nodeKind, got, err)
				}
			}
		}
	}
}

func TestTheNodeIsReadFromTheIssuerOfTheLeafAlone(t *testing.T) {
	root := sign(t, nil, key(t, "p384"), named("Root"))
	issuing := sign(t, root, key(t, "p256"), named("Issuing"))
	alpha := sign(t, issuing, key(t, "ed25519"), nodeShape("alpha"))
	inventory := sign(t, root, key(t, "p256"), func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "TLS CA", SerialNumber: "alpha"}
	})
	above := sign(t, root, key(t, "p256"), func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "Named CA", SerialNumber: "alpha"}
	})
	belowNamed := sign(t, above, key(t, "p256"), named("Below"))
	subCA := sign(t, alpha, key(t, "ed25519"), nodeShape("beta"))
	twice := sign(t, issuing, key(t, "ed25519"), with(nodeShape("alpha"), func(c *x509.Certificate) {
		oid := asn1.ObjectIdentifier{2, 5, 4, 5}
		c.Subject = pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: oid, Value: "beta"}, {Type: oid, Value: "alpha"}}}
	}))
	weak := sign(t, root, key(t, "p521"), named("Weak"))
	underWeak := sign(t, weak, key(t, "ed25519"), nodeShape("alpha"))
	otherDomain := sign(t, issuing, key(t, "ed25519"), with(nodeShape("alpha"), func(c *x509.Certificate) { c.PermittedURIDomains = []string{"example", "other"} }))
	open := sign(t, issuing, key(t, "ed25519"), with(nodeShape("alpha"), func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false }))
	const alphaID, betaID = "spiffe://example/node/alpha/unit/a.service", "spiffe://example/node/beta/unit/a.service"
	for name, c := range map[string]struct {
		uri   string
		chain []*authority
		root  *authority
		good  bool
	}{
		"the node speaks for itself":                {alphaID, []*authority{alpha, issuing}, root, true},
		"a CA of the site as the root":              {alphaID, []*authority{alpha}, issuing, true},
		"the node speaks for another":               {betaID, []*authority{alpha, issuing}, root, false},
		"the site's CA speaks for a node":           {alphaID, []*authority{issuing}, root, false},
		"the root speaks for a node":                {alphaID, []*authority{root}, root, false},
		"a serialNumber that names no node":         {alphaID, []*authority{inventory}, root, false},
		"the name one CA higher":                    {alphaID, []*authority{belowNamed, above}, root, false},
		"a node signs a CA for another":             {betaID, []*authority{subCA, alpha, issuing}, root, false},
		"two names":                                 {alphaID, []*authority{twice, issuing}, root, false},
		"a CA on P-521 between":                     {alphaID, []*authority{underWeak, weak}, root, false},
		"an intermediate for two domains":           {alphaID, []*authority{otherDomain, issuing}, root, false},
		"an intermediate without a path length":     {alphaID, []*authority{open, issuing}, root, false},
		"the CA between is missing":                 {alphaID, []*authority{alpha}, root, false},
		"the node's intermediate itself as a root":  {alphaID, []*authority{alpha}, alpha, false},
		"a leaf whose URI is outside of the domain": {"spiffe://other/node/alpha/unit/a.service", []*authority{alpha, issuing}, root, false},
	} {
		leaf := leafUnder(t, c.chain[0], c.uri)
		got, err := svid.VerifyX509(append([]*x509.Certificate{leaf.cert}, chainOf(c.chain...)...), bundleOf(t, c.root), now)
		if c.good && (err != nil || got.String() != c.uri) || !c.good && !errors.Is(err, svid.ErrUntrusted) {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
}

func TestAChainThatWillNotDoIsRefusedWithWhatIsMissing(t *testing.T) {
	root := sign(t, nil, key(t, "rsa2048"), named("Root"))
	issuing := sign(t, root, key(t, "p256"), named("Issuing"))
	short := sign(t, root, key(t, "p256"), with(named("Short"), func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 0, true }))
	stranger := sign(t, nil, key(t, "p256"), named("Stranger"))
	node := func(by *authority, edits ...func(*x509.Certificate)) *authority {
		return sign(t, by, key(t, "ed25519"), with(append([]func(*x509.Certificate){nodeShape("alpha")}, edits...)...))
	}
	good := node(issuing)
	leaf := leafUnder(t, issuing, "spiffe://example/node/alpha")
	for name, c := range map[string]struct {
		chain []*authority
		roots []*authority
		want  string
	}{
		"good":             {[]*authority{good, issuing}, []*authority{root}, ""},
		"no node":          {[]*authority{node(issuing, named("x"))}, []*authority{root}, "0 serialNumber attributes (want one, the node's name)"},
		"another node":     {[]*authority{node(issuing, nodeShape("beta")), issuing}, []*authority{root}, `node "beta"'s, not "alpha"'s`},
		"no node's name":   {[]*authority{node(issuing, nodeShape("a b"))}, []*authority{root}, "is no node's name"},
		"path length 1":    {[]*authority{node(issuing, func(c *x509.Certificate) { c.MaxPathLen = 1 })}, []*authority{root}, "path length is 1 (want basicConstraints CA:TRUE, pathlen:0)"},
		"no path length":   {[]*authority{node(issuing, func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false })}, []*authority{root}, "has no path length"},
		"no URI domain":    {[]*authority{node(issuing, func(c *x509.Certificate) { c.PermittedURIDomains = nil })}, []*authority{root}, "want nameConstraints permitted;URI:example"},
		"another domain":   {[]*authority{node(issuing, func(c *x509.Certificate) { c.PermittedURIDomains = []string{"other"} })}, []*authority{root}, `URI domains are ["other"]`},
		"may not sign":     {[]*authority{node(issuing, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign })}, []*authority{root}, "keyCertSign"},
		"for clients only": {[]*authority{node(issuing, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), issuing}, []*authority{root}, "extended key usage"},
		"expired":          {[]*authority{node(issuing, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }), issuing}, []*authority{root}, "expired"},
		"not yet valid":    {[]*authority{node(issuing, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) }), issuing}, []*authority{root}, "not valid before"},
		"a leaf":           {[]*authority{leaf, issuing}, []*authority{root}, "it is not a CA"},
		"a leaf above":     {[]*authority{good, leaf}, []*authority{root}, "is not a CA"},
		"a leaf as a root": {[]*authority{good, issuing}, []*authority{leaf}, "is not a CA"},
		"a short CA above": {[]*authority{node(short), short}, []*authority{root}, "path length 0 and 1 CA(s) below it"},
		"a CA is missing":  {[]*authority{good}, []*authority{root}, "put the CAs between them after it"},
		"another root":     {[]*authority{good, issuing}, []*authority{stranger}, "to a root"},
		"its own root":     {[]*authority{good}, []*authority{good}, "a root stands above"},
		"a P-521 root":     {[]*authority{good, issuing}, []*authority{sign(t, nil, key(t, "p521"), named("Big"))}, "P-521"},
		"a 1024 bit root":  {[]*authority{good, issuing}, []*authority{sign(t, nil, key(t, "rsa1024"), named("Old"))}, "1024 bits"},
		"nothing":          {nil, []*authority{root}, "no intermediate"},
		"no root":          {[]*authority{good, issuing}, nil, "no root"},
	} {
		_, err := ca.CheckNodeChain("example", "alpha", chainOf(c.chain...), chainOf(c.roots...), now)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestTheRequestAsksForWhatTheCheckWants(t *testing.T) {
	k := key(t, "p384")
	req, err := ca.NodeRequest("example", "alpha", k)
	if err != nil || req.CheckSignature() != nil {
		t.Fatal(err)
	}
	root := sign(t, nil, key(t, "rsa2048"), named("Root"))
	copied := sign(t, root, k, func(c *x509.Certificate) {
		*c = x509.Certificate{SerialNumber: c.SerialNumber, NotBefore: c.NotBefore, NotAfter: c.NotAfter, Subject: req.Subject, ExtraExtensions: req.Extensions}
	})
	if _, err := ca.CheckNodeChain("example", "alpha", chainOf(copied), chainOf(root), now); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func() error{
		"a bad domain": func() error { _, e := ca.NodeRequest("Example", "alpha", k); return e },
		"a bad node":   func() error { _, e := ca.NodeRequest("example", "al/pha", k); return e },
		"a P-521 key":  func() error { _, e := ca.NodeRequest("example", "alpha", key(t, "p521")); return e },
	} {
		if f() == nil {
			t.Errorf("%s: requested", name)
		}
	}
}

func TestTwoRootsStandTogetherAndTheOldOneGoes(t *testing.T) {
	old, next := newTroupe(t, "example", "alpha"), sign(t, nil, key(t, "p384"), named("Root"))
	k := key(t, "ed25519")
	moved := sign(t, next, k, nodeShape("alpha"))
	who := id(t, "spiffe://example/node/alpha/unit/a.service")
	before, _ := ca.IssueX509SVID(old.inter, old.interCert, who, edKey(), now, 0)
	after, _ := ca.IssueX509SVID(k, moved.cert, who, edKey(), now, 0)
	oldRoot := &authority{cert: old.rootCert}
	for name, c := range map[string]struct {
		chain []*x509.Certificate
		roots []*authority
		good  bool
	}{
		"old under both": {[]*x509.Certificate{before, old.interCert}, []*authority{oldRoot, next}, true},
		"new under both": {[]*x509.Certificate{after, moved.cert}, []*authority{oldRoot, next}, true},
		"new alone":      {[]*x509.Certificate{after, moved.cert}, []*authority{next}, true},
		"old when gone":  {[]*x509.Certificate{before, old.interCert}, []*authority{next}, false},
		"new too early":  {[]*x509.Certificate{after, moved.cert}, []*authority{oldRoot}, false},
	} {
		if _, err := svid.VerifyX509(c.chain, bundleOf(t, c.roots...), now); (err == nil) != c.good {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestALeafEndsWithTheFirstCAAboveIt(t *testing.T) {
	tr := newTroupe(t, "example", "alpha")
	who := id(t, "spiffe://example/node/alpha/unit/a.service")
	leaf, err := ca.IssueX509SVIDUntil(tr.inter, tr.interCert, now.Add(20*time.Minute), who, edKey(), now, 0)
	if err != nil || !leaf.NotAfter.Equal(now.Add(20*time.Minute)) {
		t.Fatalf("%v %v", leaf, err)
	}
	if _, err := ca.IssueX509SVIDUntil(tr.inter, tr.interCert, now, who, edKey(), now, 0); !errors.Is(err, ca.ErrIssuerExpired) {
		t.Fatalf("issued under an ended CA: %v", err)
	}
}
