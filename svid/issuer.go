package svid

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"strings"

	"github.com/jack-work/hush/spiffeid"
)

var subjectSerialNumber = asn1.ObjectIdentifier{2, 5, 4, 5}

func IssuerNode(c *x509.Certificate, td string) (string, error) {
	var lacks []string
	switch {
	case !c.BasicConstraintsValid || !c.IsCA:
		lacks = append(lacks, "it is not a CA (want basicConstraints CA:TRUE, pathlen:0)")
	case c.MaxPathLen < 0:
		lacks = append(lacks, "it has no path length (want basicConstraints CA:TRUE, pathlen:0)")
	case c.MaxPathLen > 0:
		lacks = append(lacks, fmt.Sprintf("its path length is %d (want basicConstraints CA:TRUE, pathlen:0)", c.MaxPathLen))
	}
	if c.KeyUsage&x509.KeyUsageCertSign == 0 {
		lacks = append(lacks, "it may not sign certificates (want keyUsage keyCertSign)")
	}
	if d := c.PermittedURIDomains; len(d) != 1 || d[0] != td {
		lacks = append(lacks, fmt.Sprintf("its permitted URI domains are %q (want nameConstraints permitted;URI:%s and no other URI)", d, td))
	}
	node, err := subjectNode(c, td)
	if err != nil {
		lacks = append(lacks, err.Error())
	}
	if len(lacks) > 0 {
		return "", fmt.Errorf("%q can not be a node's intermediate in %s: %s", c.Subject, td, strings.Join(lacks, "; "))
	}
	return node, nil
}

func subjectNode(c *x509.Certificate, td string) (string, error) {
	named := 0
	for _, n := range c.Subject.Names {
		if n.Type.Equal(subjectSerialNumber) {
			named++
		}
	}
	if named != 1 {
		return "", fmt.Errorf("its subject has %d serialNumber attributes (want one, the node's name)", named)
	}
	if _, err := spiffeid.Node(td, c.Subject.SerialNumber); err != nil {
		return "", fmt.Errorf("its subject's serialNumber is no node's name: %v", err)
	}
	return c.Subject.SerialNumber, nil
}
