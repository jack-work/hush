package oauth

import (
	"os"
	"strings"
	"testing"
)

func TestTerminalLatchRecordsStatusAndCodeBesideTheReason(t *testing.T) {
	cases := []struct {
		name   string
		rep    reply
		status int
		code   string
	}{
		{"invalid_grant", reply{400, nil, `{"error":"invalid_grant","error_description":"gone"}`}, 400, "invalid_grant"},
		{"invalid_client", reply{401, nil, `{"error":"invalid_client"}`}, 401, "invalid_client"},
		{"forbidden with an oauth error", reply{403, nil, `{"error":"access_denied"}`}, 403, "access_denied"},
	}
	for kind, grant := range grantKinds {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				f := newTransientFixture(t, grant)
				f.end.answer(c.rep)
				if _, err := f.m.Refresh(f.cfg.Name); err == nil {
					t.Fatal("want a refusal")
				}
				for where, tok := range map[string]plaintextTokens{"memory": *f.m.lookup(f.cfg.Name).tokens.Load(), "disk": f.stored(t)} {
					if tok.relogin == "" {
						t.Fatalf("%s: no latch", where)
					}
					if tok.reloginStatus != c.status || tok.reloginCode != c.code {
						t.Errorf("%s: latch records %d %q, want %d %q", where, tok.reloginStatus, tok.reloginCode, c.status, c.code)
					}
				}
				raw, err := os.ReadFile(f.m.filePath(f.cfg.Name))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), "relogin_status = ") {
					t.Errorf("status is not a field of the file:\n%s", raw)
				}
				if c.code != "" && !strings.Contains(string(raw), `relogin_code = "`+c.code+`"`) {
					t.Errorf("code is not a field of the file:\n%s", raw)
				}
			})
		}
	}
}

func TestStructuredLatchRoundTrips(t *testing.T) {
	f := newTransientFixture(t, "")
	st := f.m.lookup(f.cfg.Name)
	latched := *st.tokens.Load()
	latched.relogin = "token endpoint 400: invalid_grant"
	latched.reloginStatus = 400
	latched.reloginCode = "invalid_grant"
	if err := f.m.saveFile(f.cfg, latched); err != nil {
		t.Fatal(err)
	}
	got := f.stored(t)
	if got.relogin != latched.relogin || got.reloginStatus != 400 || got.reloginCode != "invalid_grant" {
		t.Fatalf("round trip = %q %d %q", got.relogin, got.reloginStatus, got.reloginCode)
	}
	if got.access != latched.access || got.refresh != latched.refresh || got.prevRefresh != latched.prevRefresh {
		t.Fatal("round trip changed the token pair")
	}

	cleared := latched
	cleared.relogin, cleared.reloginStatus, cleared.reloginCode = "", 0, ""
	if err := f.m.saveFile(f.cfg, cleared); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.m.filePath(f.cfg.Name))
	if strings.Contains(string(raw), "relogin") {
		t.Fatalf("a cleared latch left fields behind:\n%s", raw)
	}
}

func TestStoredLatchFieldsAreValidatedOnLoad(t *testing.T) {
	tokenLike := strings.Repeat("a", 33) + "-" + strings.Repeat("b", 20)
	cases := []struct {
		name       string
		status     int
		code       string
		wantStatus int
		wantCode   string
	}{
		{"plain", 429, "temporarily_unavailable", 429, "temporarily_unavailable"},
		{"negative status", -1, "slow_down", 0, "slow_down"},
		{"status beyond http", 9999, "slow_down", 0, "slow_down"},
		{"code with spaces", 429, "two words", 429, ""},
		{"code that looks like a token", 429, tokenLike, 429, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newTransientFixture(t, "")
			latched := *f.m.lookup(f.cfg.Name).tokens.Load()
			latched.relogin = "token endpoint 400: invalid_grant"
			latched.reloginStatus, latched.reloginCode = c.status, c.code
			if err := f.m.saveFile(f.cfg, latched); err != nil {
				t.Fatal(err)
			}
			got := f.stored(t)
			if got.reloginStatus != c.wantStatus || got.reloginCode != c.wantCode {
				t.Errorf("loaded %d %q, want %d %q", got.reloginStatus, got.reloginCode, c.wantStatus, c.wantCode)
			}
		})
	}
}

func TestLatchFieldsWithoutAReasonAreIgnored(t *testing.T) {
	f := newTransientFixture(t, "")
	stray := *f.m.lookup(f.cfg.Name).tokens.Load()
	stray.reloginStatus, stray.reloginCode = 429, "temporarily_unavailable"
	if err := f.m.saveFile(f.cfg, stray); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(f.m.filePath(f.cfg.Name))
	if strings.Contains(string(raw), "relogin") {
		t.Fatalf("fields without a latch were written:\n%s", raw)
	}
}
