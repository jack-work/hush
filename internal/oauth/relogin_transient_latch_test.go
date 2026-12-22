package oauth

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	latchedAccess  = "ACCESS-before-the-latch-0001"
	latchedRefresh = "REFRESH-before-the-latch-0002"
	latchedPrev    = "REFRESH-prev-before-the-latch-0003"
)

type issuer struct {
	mu    sync.Mutex
	forms []url.Values
	srv   *httptest.Server
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	is := &issuer{}
	is.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(raw))
		is.mu.Lock()
		is.forms = append(is.forms, form)
		is.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"ACCESS-after-the-latch-0004","refresh_token":"REFRESH-after-the-latch-0005","expires_in":600}`)
	}))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) posts() int {
	is.mu.Lock()
	defer is.mu.Unlock()
	return len(is.forms)
}

type latchedCredential struct {
	dir   string
	key   *age.X25519Identity
	cfg   Config
	path  string
	iss   *issuer
	state plaintextTokens
}

func latchCredential(t *testing.T, grant string, mode os.FileMode, latch plaintextTokens) *latchedCredential {
	t.Helper()
	lc := &latchedCredential{dir: t.TempDir(), key: newTestKey(t), iss: newIssuer(t)}
	lc.cfg = Config{
		Name:         "telefono",
		TokenURL:     lc.iss.srv.URL,
		ClientID:     "client-1",
		Scopes:       "openid offline_access",
		RedirectURI:  "http://127.0.0.1/cb",
		AuthorizeURL: "http://127.0.0.1/authorize",
		Grant:        grant,
	}
	writer := newTestManager(t, lc.dir, lc.key)
	lc.state = plaintextTokens{
		access:    latchedAccess,
		refresh:   latchedRefresh,
		metadata:  map[string]string{"api_base": "https://api.example.test"},
		issuedAt:  time.UnixMilli(1_700_000_000_000),
		expiresAt: time.UnixMilli(1_700_000_600_000),
	}
	lc.state.relogin, lc.state.reloginStatus, lc.state.reloginCode = latch.relogin, latch.reloginStatus, latch.reloginCode
	if err := writer.saveFile(lc.cfg, lc.state); err != nil {
		t.Fatalf("write latched credential: %v", err)
	}
	lc.path = writer.filePath(lc.cfg.Name)
	if err := os.Chmod(lc.path, mode); err != nil {
		t.Fatal(err)
	}
	return lc
}

func legacyLatch(reason string) plaintextTokens { return plaintextTokens{relogin: reason} }

func (lc *latchedCredential) agent(t *testing.T) (*Manager, *bytes.Buffer) {
	t.Helper()
	m := newTestManager(t, lc.dir, lc.key)
	var logs bytes.Buffer
	m.logger = log.New(&logs, "", 0)
	m.httpClient = lc.iss.srv.Client()
	return m, &logs
}

func (lc *latchedCredential) onDisk(t *testing.T) (Config, plaintextTokens) {
	t.Helper()
	m := newTestManager(t, lc.dir, lc.key)
	cfg, tok, _, err := m.loadFile(lc.path)
	if err != nil {
		t.Fatalf("read credential: %v", err)
	}
	return cfg, tok
}

func (lc *latchedCredential) bytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(lc.path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (lc *latchedCredential) wantTokensKept(t *testing.T, got plaintextTokens) {
	t.Helper()
	if got.access != latchedAccess || got.refresh != latchedRefresh {
		t.Fatalf("token pair changed: %q %q", got.access, got.refresh)
	}
	if !got.issuedAt.Equal(lc.state.issuedAt) || !got.expiresAt.Equal(lc.state.expiresAt) {
		t.Fatalf("lifetime changed: %v %v", got.issuedAt, got.expiresAt)
	}
	if !reflect.DeepEqual(got.metadata, lc.state.metadata) {
		t.Fatalf("metadata changed: %v", got.metadata)
	}
}

var f9203c3Latches = []struct {
	name   string
	reason string
}{
	{"429 temporarily_unavailable", "token endpoint 429: temporarily_unavailable: Too many requests. The endpoint is temporarily unavailable. Try again later."},
	{"429 with no error body", "token endpoint 429: body of 0 bytes"},
	{"slow_down on 400", "token endpoint 400: slow_down"},
	{"temporarily_unavailable on 400", "token endpoint 400: temporarily_unavailable"},
	{"503", "token endpoint 503: body of 13 bytes"},
	{"500 with a code", "token endpoint 500: server_error: try later"},
	{"entra slow_down", "entra token endpoint 400: slow_down"},
	{"google busy", "Google token service busy (HTTP 503)"},
	{"network", "dial tcp 127.0.0.1:443: connect: connection refused"},
	{"token service unreachable", "ChatGPT token service unreachable"},
}

var terminalLatches = []struct {
	name   string
	reason string
}{
	{"invalid_grant", "token endpoint 400: invalid_grant"},
	{"invalid_grant with description", "token endpoint 400: invalid_grant: The refresh token has not been found"},
	{"invalid_client", "token endpoint 401: invalid_client"},
	{"invalid_request", "token endpoint 400: invalid_request"},
	{"unauthorized_client", "token endpoint 400: unauthorized_client"},
	{"4xx without a body", "token endpoint 403: body of 6 bytes"},
	{"entra invalid_grant", "entra token endpoint 400: invalid_grant: AADSTS70008"},
	{"copilot 401", "copilot token exchange 401: bad_credentials"},
	{"google invalid_grant", "Google token request refused (HTTP 400, invalid_grant)"},
	{"chatgpt refused", "ChatGPT token request refused (HTTP 401)"},
	{"anthropic refused", "Anthropic token request refused (HTTP 400)"},
	{"scrubbed text", refusedReason},
	{"account changed", "ChatGPT account changed; sign in again"},
	{"empty access token", "token endpoint returned empty access_token"},
	{"terminal code, transient words in the description", "token endpoint 400: invalid_grant: service unreachable, try later, HTTP 503, 429"},
	{"terminal code, back-off code in the description", "token endpoint 401: invalid_client: not temporarily_unavailable"},
}

func TestLegacyLatchFormatsAreReadByOneFunction(t *testing.T) {
	cases := []struct {
		reason  string
		status  int
		code    string
		network bool
	}{
		{"token endpoint 429: temporarily_unavailable: Too many requests.", 429, "temporarily_unavailable", false},
		{"token endpoint 429: body of 0 bytes", 429, "body", false},
		{"token endpoint 400: slow_down", 400, "slow_down", false},
		{"token endpoint 503: body of 13 bytes", 503, "body", false},
		{"entra token endpoint 400: invalid_grant: AADSTS70008", 400, "invalid_grant", false},
		{"copilot token exchange 401: bad_credentials", 401, "bad_credentials", false},
		{"ChatGPT token request refused (HTTP 401)", 401, "", false},
		{"Google token request refused (HTTP 400, invalid_grant)", 400, "invalid_grant", false},
		{"Google token service busy (HTTP 503)", 503, "", false},
		{"dial tcp 127.0.0.1:443: connect: connection refused", 0, "", true},
		{"ChatGPT token service unreachable", 0, "", true},
		{"refresh refused", 0, "", false},
		{"", 0, "", false},
		{"token endpoint returned empty access_token", 0, "", false},
		{"token endpoint 400: invalid_grant: HTTP 503 unreachable", 400, "invalid_grant", false},
		{"see token endpoint 429: temporarily_unavailable", 0, "", false},
	}
	for _, c := range cases {
		status, code, network := legacyReasonFacts(c.reason)
		if status != c.status || code != c.code || network != c.network {
			t.Errorf("%q = %d %q %v, want %d %q %v", c.reason, status, code, network, c.status, c.code, c.network)
		}
	}
}

func TestTransientLatchDecision(t *testing.T) {
	structured := func(reason string, status int, code string) plaintextTokens {
		return plaintextTokens{relogin: reason, reloginStatus: status, reloginCode: code}
	}
	cases := []struct {
		name  string
		tok   plaintextTokens
		class string
		grant string
	}{
		{"no latch", plaintextTokens{}, "", ""},
		{"structured 429", structured("x", 429, ""), "429", ""},
		{"structured 500", structured("x", 500, ""), "5xx", ""},
		{"structured 599", structured("x", 599, ""), "5xx", ""},
		{"structured temporarily_unavailable", structured("x", 400, "temporarily_unavailable"), "temporarily_unavailable", ""},
		{"structured slow_down", structured("x", 0, "slow_down"), "slow_down", ""},
		{"structured invalid_grant", structured("x", 400, "invalid_grant"), "", ""},
		{"structured 403 without an oauth error", structured("x", 403, ""), "no oauth error", ""},
		{"structured 499 without an oauth error", structured("x", 499, ""), "no oauth error", ""},
		{"structured 401 without an oauth error", structured("x", 401, ""), "no oauth error", ""},
		{"Copilot 401 is GitHub refusing the token", structured("x", 401, ""), "", GrantCopilot},
		{"Copilot 401 as 0.18.5 wrote it", legacyLatch("copilot token exchange 401: body of 30 bytes"), "", GrantCopilot},
		{"Copilot 401 in an old sentence with a busy code", legacyLatch("copilot token exchange 401: slow_down"), "", GrantCopilot},
		{"Copilot 429 as 0.18.5 wrote it", legacyLatch("copilot token exchange 429: body of 30 bytes"), "429", GrantCopilot},
		{"Copilot 403 page", structured("x", 403, ""), "no oauth error", GrantCopilot},
		{"structured 307", structured("x", 307, ""), "redirect", ""},
		{"structured 408", structured("x", 408, ""), "408", ""},
		{"structured 403 with an oauth error", structured("x", 403, "access_denied"), "", ""},
		{"legacy 4xx without a code stays terminal", legacyLatch("Anthropic token request refused (HTTP 400)"), "", ""},
		{"structured beats prose that sounds transient", structured("token endpoint 429: temporarily_unavailable", 400, "invalid_grant"), "", ""},
		{"structured beats prose that sounds terminal", structured("token endpoint 400: invalid_grant", 429, ""), "429", ""},
		{"structured terminal beats network words", structured("dial tcp: connection refused", 400, "invalid_grant"), "", ""},
		{"legacy 429", legacyLatch("token endpoint 429: body of 0 bytes"), "429", ""},
		{"legacy 408", legacyLatch("token endpoint 408: body of 0 bytes"), "408", ""},
		{"legacy 425", legacyLatch("token endpoint 425: body of 0 bytes"), "425", ""},
		{"legacy 503", legacyLatch("token endpoint 503: body of 13 bytes"), "5xx", ""},
		{"legacy code", legacyLatch("token endpoint 400: slow_down"), "slow_down", ""},
		{"legacy network", legacyLatch("dial tcp: connection refused"), "network", ""},
		{"legacy invalid_grant", legacyLatch("token endpoint 400: invalid_grant"), "", ""},
		{"legacy scrubbed", legacyLatch(refusedReason), "", ""},
	}
	for _, c := range cases {
		class, ok := c.tok.transientLatch(c.grant)
		if class != c.class || ok != (c.class != "") {
			t.Errorf("%s: class %q ok %v, want %q", c.name, class, ok, c.class)
		}
	}
}

func TestAgentLoadDropsAF9203c3TransientLatchAndTheNextRefreshSucceeds(t *testing.T) {
	for kind, grant := range grantKinds {
		for _, c := range f9203c3Latches {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				lc := latchCredential(t, grant, 0600, legacyLatch(c.reason))
				m, logs := lc.agent(t)

				if err := m.Start(); err != nil {
					t.Fatalf("start: %v", err)
				}
				if lc.iss.posts() != 0 {
					t.Fatalf("loading POSTed %d times", lc.iss.posts())
				}
				if strings.Contains(string(lc.bytes(t)), "relogin") {
					t.Fatalf("latch still on disk:\n%s", lc.bytes(t))
				}
				cfg, tok := lc.onDisk(t)
				lc.wantTokensKept(t, tok)
				if !reflect.DeepEqual(cfg, lc.cfg) {
					t.Fatalf("config changed: %+v", cfg)
				}
				if p := m.lookup(lc.cfg.Name).tokens.Load(); p.relogin != "" {
					t.Fatalf("latch still in memory: %q", p.relogin)
				}

				got, err := m.Refresh(lc.cfg.Name)
				if err != nil || got != "ACCESS-after-the-latch-0004" {
					t.Fatalf("refresh = %q, %v", got, err)
				}
				if lc.iss.posts() != 1 {
					t.Fatalf("refresh POSTed %d times, want 1", lc.iss.posts())
				}
				if grant == "" && lc.iss.forms[0].Get("refresh_token") != latchedRefresh {
					t.Fatalf("refreshed with %q, not the stored token", lc.iss.forms[0].Get("refresh_token"))
				}
				if _, tok := lc.onDisk(t); tok.access != "ACCESS-after-the-latch-0004" || tok.relogin != "" {
					t.Fatalf("disk after refresh: %q relogin %q", tok.access, tok.relogin)
				}
				if n := strings.Count(logs.String(), "\n"); n != 1 {
					t.Fatalf("%d log lines, want one:\n%s", n, logs.String())
				}
			})
		}
	}
}

func TestDroppingALatchLogsOneLineWithNameAndClassAndNoTokenText(t *testing.T) {
	cases := map[string]string{
		"token endpoint 429: temporarily_unavailable: Too many": "429",
		"token endpoint 503: body of 13 bytes":                  "5xx",
		"token endpoint 400: slow_down":                         "slow_down",
		"dial tcp: connection refused":                          "network",
	}
	for reason, class := range cases {
		lc := latchCredential(t, "", 0600, legacyLatch(reason))
		m, logs := lc.agent(t)
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		line := strings.TrimSpace(logs.String())
		if strings.Contains(line, "\n") || !strings.Contains(line, lc.cfg.Name) || !strings.Contains(line, "("+class+")") {
			t.Errorf("%q: log = %q, want one line naming %s and %s", reason, line, lc.cfg.Name, class)
		}
		for _, secret := range []string{latchedAccess, latchedRefresh, latchedPrev, "Too many"} {
			if strings.Contains(line, secret) {
				t.Errorf("log line carries %q: %s", secret, line)
			}
		}
	}
}

func TestRefreshDropsATransientLatchTheLoadCouldNotClear(t *testing.T) {
	for kind, grant := range grantKinds {
		for _, c := range f9203c3Latches {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				lc := latchCredential(t, grant, 0600, legacyLatch(c.reason))
				m, _ := lc.agent(t)
				real := m.renameFile
				m.renameFile = func(string, string) error { return errors.New("disk full") }
				if err := m.Start(); err != nil {
					t.Fatalf("start: %v", err)
				}
				if p := m.lookup(lc.cfg.Name).tokens.Load(); p.relogin == "" {
					t.Fatal("the latch went away although the write failed")
				}
				if !strings.Contains(string(lc.bytes(t)), "relogin_required") {
					t.Fatal("a failed write changed the file")
				}

				m.renameFile = real
				got, err := m.Refresh(lc.cfg.Name)
				if err != nil || got != "ACCESS-after-the-latch-0004" {
					t.Fatalf("refresh = %q, %v", got, err)
				}
				if lc.iss.posts() != 1 {
					t.Fatalf("refresh POSTed %d times, want 1", lc.iss.posts())
				}
				if _, tok := lc.onDisk(t); tok.relogin != "" || tok.access != "ACCESS-after-the-latch-0004" {
					t.Fatalf("disk: %q relogin %q", tok.access, tok.relogin)
				}
			})
		}
	}
}

func TestRefreshWithAFailingClearReportsATransientErrorAndKeepsTheFile(t *testing.T) {
	lc := latchCredential(t, "", 0600, legacyLatch("token endpoint 429: body of 0 bytes"))
	m, _ := lc.agent(t)
	m.renameFile = func(string, string) error { return errors.New("disk full") }
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	before := lc.bytes(t)
	_, err := m.Refresh(lc.cfg.Name)
	if !errors.Is(err, ErrRefreshTransient) || errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("err = %v, want transient only", err)
	}
	if lc.iss.posts() != 0 {
		t.Fatal("refreshed while the latch could not be cleared")
	}
	if !bytes.Equal(before, lc.bytes(t)) {
		t.Fatal("a failed clear changed the file")
	}
	leftovers, _ := filepath.Glob(filepath.Join(lc.dir, "oauth", ".credential-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}

func TestTerminalLatchesStayLatchedAndPostNothing(t *testing.T) {
	type row struct {
		name, grant string
		latch       plaintextTokens
	}
	rows := []row{
		{"copilot/401", GrantCopilot, plaintextTokens{relogin: "copilot token exchange 401: body of 30 bytes", reloginStatus: 401}},
		{"copilot/401 as 0.18.5 wrote it", GrantCopilot, legacyLatch("copilot token exchange 401: body of 30 bytes")},
		{"copilot/401 in an old sentence with a busy code", GrantCopilot, legacyLatch("copilot token exchange 401: slow_down")},
	}
	for kind, grant := range grantKinds {
		for _, c := range terminalLatches {
			rows = append(rows, row{kind + "/" + c.name, grant, legacyLatch(c.reason)})
		}
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			lc := latchCredential(t, c.grant, 0600, c.latch)
			before := lc.bytes(t)
			m, logs := lc.agent(t)
			if err := m.Start(); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ {
				if _, err := m.Refresh(lc.cfg.Name); !errors.Is(err, ErrRefreshPermanent) {
					t.Fatalf("refresh %d: err = %v, want permanent", i, err)
				}
			}
			if lc.iss.posts() != 0 {
				t.Fatalf("POSTed %d times for a terminal latch", lc.iss.posts())
			}
			if !bytes.Equal(before, lc.bytes(t)) {
				t.Fatalf("file changed:\n%s", lc.bytes(t))
			}
			if logs.Len() != 0 {
				t.Fatalf("logged %q for a latch that stays", logs.String())
			}
		})
	}
}

func TestStructuredLatchDecidesWithoutReadingTheReason(t *testing.T) {
	cases := []struct {
		name  string
		latch plaintextTokens
		clear bool
	}{
		{"429 recorded, prose says invalid_grant", plaintextTokens{relogin: "token endpoint 400: invalid_grant", reloginStatus: 429}, true},
		{"code recorded, prose says invalid_grant", plaintextTokens{relogin: "token endpoint 400: invalid_grant", reloginStatus: 400, reloginCode: "slow_down"}, true},
		{"invalid_grant recorded, prose says 429", plaintextTokens{relogin: "token endpoint 429: temporarily_unavailable", reloginStatus: 400, reloginCode: "invalid_grant"}, false},
		{"invalid_client recorded, prose says network", plaintextTokens{relogin: "dial tcp: connection refused", reloginStatus: 401, reloginCode: "invalid_client"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			lc := latchCredential(t, "", 0600, c.latch)
			m, _ := lc.agent(t)
			if err := m.Start(); err != nil {
				t.Fatal(err)
			}
			cleared := m.lookup(lc.cfg.Name).tokens.Load().relogin == ""
			if cleared != c.clear {
				t.Fatalf("cleared = %v, want %v", cleared, c.clear)
			}
			raw := string(lc.bytes(t))
			if c.clear && (strings.Contains(raw, "relogin_required") || strings.Contains(raw, "relogin_status") || strings.Contains(raw, "relogin_code")) {
				t.Fatalf("latch fields left behind:\n%s", raw)
			}
			if !c.clear && !strings.Contains(raw, "relogin_status") {
				t.Fatalf("a terminal latch lost its structure:\n%s", raw)
			}
		})
	}
}

func TestClearedFileKeepsItsModeAndLeavesNoTempFiles(t *testing.T) {
	for _, mode := range []os.FileMode{0600, 0640, 0660} {
		lc := latchCredential(t, GrantClientCredentials, mode, legacyLatch("token endpoint 429: body of 0 bytes"))
		m, _ := lc.agent(t)
		if err := m.Start(); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(lc.path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode {
			t.Errorf("mode %v became %v", mode, fi.Mode().Perm())
		}
		entries, _ := os.ReadDir(filepath.Join(lc.dir, "oauth"))
		if len(entries) != 1 {
			t.Errorf("oauth dir holds %d entries after the clear, want only the credential", len(entries))
		}
	}
}

func TestClearIsAtomicWhenTheRenameFails(t *testing.T) {
	lc := latchCredential(t, "", 0640, legacyLatch("token endpoint 429: body of 0 bytes"))
	before := lc.bytes(t)
	m, _ := lc.agent(t)
	m.renameFile = func(string, string) error { return errors.New("power cut") }
	if err := m.Start(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, lc.bytes(t)) {
		t.Fatal("credential file changed although the rename failed")
	}
	if fi, _ := os.Stat(lc.path); fi.Mode().Perm() != 0640 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
}

func TestAdoptDropsATransientLatch(t *testing.T) {
	lc := latchCredential(t, "", 0600, legacyLatch("token endpoint 429: body of 0 bytes"))
	m, _ := lc.agent(t)
	if err := m.Adopt(lc.cfg.Name); err != nil {
		t.Fatal(err)
	}
	if m.lookup(lc.cfg.Name).tokens.Load().relogin != "" {
		t.Fatal("adopted a transient latch")
	}
	if strings.Contains(string(lc.bytes(t)), "relogin") {
		t.Fatal("latch still on disk")
	}
}

func TestTransientRefusalWritesNoLatch(t *testing.T) {
	f := newTransientFixture(t, "")
	f.end.answer(reply{429, nil, `{"error":"temporarily_unavailable"}`})
	f.m.Refresh(f.cfg.Name)
	raw, _ := os.ReadFile(f.m.filePath(f.cfg.Name))
	if strings.Contains(string(raw), "relogin") {
		t.Fatalf("a transient refusal wrote a latch:\n%s", raw)
	}
}
