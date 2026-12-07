//go:build linux

package credserve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

const exclusiveExtra = `
[instances.only-builder]
kind = "exec"
command = ["/bin/sh", "-c", "printf '{\"token\":\"tok-only\",\"expires_at\":%d}' $(( $(date +%s) + 3600 ))"]
exclusive = true

[principals.builder]
users = ["me"]
credentials = ["only-builder"]

[principals.wide]
users = ["me"]
credentials = ["anthropic-work"]
`

func exclusiveConsent(t *testing.T, principal string) string {
	t.Helper()
	grants := filepath.Join(t.TempDir(), "grants.json")
	doc, _ := json.Marshal(map[string]any{"grants": []map[string]any{
		{"id": "g-1", "principal": principal, "credential": "only-builder", "expires_at": time.Now().Add(time.Hour).Unix(), "approved_by": "owner"},
	}})
	if err := os.WriteFile(grants, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	return grants
}

func TestExclusiveAnswersOnlyThePrincipalsThatNameIt(t *testing.T) {
	p := newPrincipalRig(t, "me", exclusiveExtra, withConsent(exclusiveConsent(t, "wide")))
	if a := p.request("builder", http.MethodGet, "/cred/only-builder"); a.status != 200 || a.Token != "tok-only" {
		t.Fatalf("its principal: %d %q", a.status, a.raw)
	}
	if a := p.request("wide", http.MethodGet, "/cred/only-builder"); a.status != 403 || a.Error != "not_granted" || a.Token != "" {
		t.Fatalf("another principal under a live consent grant: %d %q", a.status, a.raw)
	}
	if a := p.request("legacy", http.MethodGet, "/cred/only-builder"); a.status != 403 || a.Error != "not_granted" || a.Token != "" {
		t.Fatalf("the owner socket: %d %q", a.status, a.raw)
	}
	if a := p.request("legacy", http.MethodGet, "/cred/"+instName); a.status != 200 {
		t.Fatalf("control: the owner socket stopped serving a shared instance: %d %q", a.status, a.raw)
	}
	if !strings.Contains(p.logs.String(), "cred: REFUSED only-builder on the owner socket: exclusive") {
		t.Fatalf("no refusal line: %s", p.logs.String())
	}
}

func TestExclusiveIsNeverAConsentGrantToAUnit(t *testing.T) {
	p := newPrincipalRig(t, "me", exclusiveExtra, withConsent(exclusiveConsent(t, "systemd:job.service")))
	if _, err := p.srv.authorizeCred(PrincipalAuth{Name: "systemd:job.service"}, "only-builder"); err == nil {
		t.Fatal("a consent grant to a unit reached an exclusive instance")
	}
	if _, err := p.srv.authorizeCred(PrincipalAuth{Name: "builder", Credentials: map[string]bool{"only-builder": true}}, "only-builder"); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestExclusiveConfigValidation(t *testing.T) {
	key, _ := age.GenerateX25519Identity()
	inst := "[instances.a]\nkind = \"exec\"\ncommand = [\"/bin/true\"]\nexclusive = true\n"
	base := fmt.Sprintf("recipient = %q\nallow_user = \"gateway\"\n", key.Recipient().String()) + inst
	if _, err := ParseConfig([]byte(base + "[principals.builder]\nusers = [\"u\"]\ncredentials = [\"a\"]\n")); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, tc := range map[string]struct{ body, want string }{
		"builtin cred": {"[principals.cred]\nusers = [\"u\"]\ncredentials = [\"a\"]\n", "builtin cred principal is never granted one"},
		"drop refresh": {"[principals.drop]\nusers = [\"u\"]\nrefresh = true\nrefresh_credentials = [\"a\"]\n", "builtin drop principal"},
		"a unit grant": {"[principals.builder]\nusers = [\"u\"]\ncredentials = [\"a\"]\n[systemd]\nsocket = \"/run/hush/systemd.sock\"\n[systemd.units.\"job.service\"]\ntoken = \"a\"\n", "never by LoadCredential"},
	} {
		_, err := ParseConfig([]byte(base + tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestExclusiveIsNotMintedByTheOwnerSocketsRefresh(t *testing.T) {
	p := newPrincipalRig(t, "me", exclusiveExtra)
	if a := p.request("legacy", http.MethodPost, "/refresh/only-builder"); a.status != 403 || a.Error != "not_granted" {
		t.Fatalf("owner refresh of an exclusive instance: %d %q", a.status, a.raw)
	}
	if a := p.request("legacy", http.MethodPost, "/refresh/"+instName); a.status == 403 {
		t.Fatalf("control: the owner socket stopped refreshing a shared instance: %d %q", a.status, a.raw)
	}
}
