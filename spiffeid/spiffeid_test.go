package spiffeid

import (
	"strings"
	"testing"
)

func TestParseAcceptsWhatTheContractNames(t *testing.T) {
	for _, s := range []string{
		"spiffe://example/node/alpha",
		"spiffe://example/node/alpha/unit/figaro.service",
		"spiffe://example/node/beta/uid/1000",
		"spiffe://example/node/beta/figaro/0123456789abcdef0123456789abcdef",
		"spiffe://a/x_y-z.w",
	} {
		id, err := Parse(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if id.String() != s {
			t.Fatalf("round trip %s -> %s", s, id)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"other scheme":    "https://example/node/alpha",
		"no path":         "spiffe://example",
		"bare slash":      "spiffe://example/",
		"empty segment":   "spiffe://example/node//alpha",
		"trailing slash":  "spiffe://example/node/alpha/",
		"dot":             "spiffe://example/node/./alpha",
		"dotdot":          "spiffe://example/node/../root",
		"port":            "spiffe://example:443/node/alpha",
		"user info":       "spiffe://x@example/node/alpha",
		"query":           "spiffe://example/node/alpha?a=b",
		"fragment":        "spiffe://example/node/alpha#f",
		"escape":          "spiffe://example/node/sp%61in",
		"upper domain":    "spiffe://Example/node/alpha",
		"dotted domain":   "spiffe://example.info/node/alpha",
		"bad char":        "spiffe://example/node/sp ain",
		"too long":        "spiffe://example/" + strings.Repeat("a", maxLen),
		"empty":           "",
		"leading hyphen":  "spiffe://-example/node/alpha",
		"trailing hyphen": "spiffe://example-/node/alpha",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s: %q parsed", name, s)
		}
	}
}

func TestNodeScope(t *testing.T) {
	cases := []struct {
		id     string
		node   string
		isNode bool
		under  string
	}{
		{"spiffe://k/node/alpha", "alpha", true, "alpha"},
		{"spiffe://k/node/alpha/unit/x.service", "alpha", false, "alpha"},
		{"spiffe://k/svc/alpha", "", false, ""},
		{"spiffe://k/node", "", false, ""},
	}
	for _, c := range cases {
		id, err := Parse(c.id)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := id.Node()
		if n != c.node || id.IsNode() != c.isNode {
			t.Errorf("%s: node %q isNode %v", c.id, n, id.IsNode())
		}
		if c.under != "" && !id.Under(c.under) {
			t.Errorf("%s: not under %s", c.id, c.under)
		}
		if id.Under("beta") {
			t.Errorf("%s: under beta", c.id)
		}
	}
}
