//go:build linux

package credserve

import (
	"net/http"
	"strings"
	"testing"
)

func TestCredRefusesAnyQueryOnEverySocket(t *testing.T) {
	p := newPrincipalRig(t, "me", servedQueryExtra)
	for _, sock := range []string{"legacy", "builder"} {
		for _, q := range []string{"?narrow=%7B%7D", "?x=1", "?"} {
			a := p.request(sock, http.MethodGet, "/cred/"+instName+q)
			if q == "?" {
				if a.status != 200 {
					t.Fatalf("%s %q: an empty query is no query: %d %q", sock, q, a.status, a.raw)
				}
				continue
			}
			want := "invalid_request"
			if strings.HasPrefix(q, "?narrow=") {
				want = "narrow_unsupported"
			}
			if a.status != http.StatusBadRequest || a.Error != want || a.Token != "" {
				t.Fatalf("%s %q: %d %q", sock, q, a.status, a.raw)
			}
		}
		if a := p.request(sock, http.MethodGet, "/cred/"+instName); a.status != 200 || a.Token == "" {
			t.Fatalf("control %s: %d %q", sock, a.status, a.raw)
		}
	}
}

const servedQueryExtra = `
[principals.builder]
users = ["me"]
credentials = ["anthropic-work"]
`
