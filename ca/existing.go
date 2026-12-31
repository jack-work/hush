package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/spiffeid"
	"github.com/jack-work/hush/svid"
)

var requestedExtensions = []asn1.ObjectIdentifier{{2, 5, 29, 15}, {2, 5, 29, 19}, {2, 5, 29, 30}}

func NodeRequest(td, node string, key crypto.Signer) (*x509.CertificateRequest, error) {
	if _, err := spiffeid.Node(td, node); err != nil {
		return nil, err
	}
	if err := bundle.CheckAuthorityKey(key.Public()); err != nil {
		return nil, fmt.Errorf("node key: %w", err)
	}
	wanted := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: node, SerialNumber: node},
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		PermittedURIDomains:         []string{td},
		PermittedDNSDomainsCritical: true,
	}
	shape, err := create(wanted, wanted, key.Public(), key)
	if err != nil {
		return nil, err
	}
	req := &x509.CertificateRequest{Subject: wanted.Subject}
	for _, e := range shape.Extensions {
		if slices.ContainsFunc(requestedExtensions, e.Id.Equal) {
			req.ExtraExtensions = append(req.ExtraExtensions, e)
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, req, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(der)
}

func CheckNodeChain(td, node string, chain, roots []*x509.Certificate, now time.Time) ([]*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("no intermediate certificate")
	}
	if len(roots) == 0 {
		return nil, errors.New("no root certificate")
	}
	got, err := svid.IssuerNode(chain[0], td)
	if err != nil {
		return nil, err
	}
	if got != node {
		return nil, fmt.Errorf("the intermediate is node %q's, not %q's", got, node)
	}
	if err := bundle.CheckAuthorityKey(chain[0].PublicKey); err != nil {
		return nil, fmt.Errorf("%q has %w", chain[0].Subject, err)
	}
	for _, c := range chain {
		if !signsForServersAndClients(c) {
			return nil, fmt.Errorf("%q has an extended key usage without server and client authentication: leave extendedKeyUsage out, or name serverAuth and clientAuth", c.Subject)
		}
	}
	for _, c := range slices.Concat(chain[1:], roots) {
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("%q is not a CA: only the node's intermediate, the CAs above it and the roots belong here", c.Subject)
		}
		if err := bundle.CheckAuthorityKey(c.PublicKey); err != nil {
			return nil, fmt.Errorf("%q has %w", c.Subject, err)
		}
	}
	anchors, between := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range roots {
		anchors.AddCert(c)
	}
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	paths, err := chain[0].Verify(x509.VerifyOptions{Roots: anchors, Intermediates: between, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		return nil, explain(err, chain[0], now)
	}
	var best []*x509.Certificate
	for _, p := range paths {
		if refused := pathLengths(p); refused != nil {
			err = refused
			continue
		}
		if best == nil || PathEnd(p).After(PathEnd(best)) {
			best = p
		}
	}
	if best == nil {
		return nil, err
	}
	return best, nil
}

func PathEnd(path []*x509.Certificate) time.Time {
	end := path[0].NotAfter
	for _, c := range path[1:] {
		end = earlier(end, c.NotAfter)
	}
	return end
}

func signsForServersAndClients(c *x509.Certificate) bool {
	if len(c.ExtKeyUsage)+len(c.UnknownExtKeyUsage) == 0 || slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return true
	}
	return slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
}

func pathLengths(path []*x509.Certificate) error {
	if len(path) < 2 {
		return fmt.Errorf("%q is given as a root too: a root stands above the node's intermediate", path[0].Subject)
	}
	for i, c := range path[1:] {
		if c.MaxPathLen >= 0 && c.MaxPathLen < i+1 {
			return fmt.Errorf("%q has path length %d and %d CA(s) below it, the node's intermediate among them: it needs %d or more, or another CA must sign the node", c.Subject, c.MaxPathLen, i+1, i+1)
		}
	}
	return nil
}

func explain(err error, node *x509.Certificate, now time.Time) error {
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
		c := invalid.Cert
		if now.Before(c.NotBefore) {
			return fmt.Errorf("%q is not valid before %s", c.Subject, c.NotBefore.Format(time.RFC3339))
		}
		return fmt.Errorf("%w: %q at %s", ErrIssuerExpired, c.Subject, c.NotAfter.Format(time.RFC3339))
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return fmt.Errorf("no way from %q (signed by %q) to a root: put the CAs between them after it in the same file, and the root in the root file: %w", node.Subject, node.Issuer, err)
	}
	return err
}
