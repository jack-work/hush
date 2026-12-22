package oauth

import (
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/jack-work/hush/internal/secrets"
)

// fakeDoer answers every token-endpoint POST with a fixed status/body.
type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func newStepClock() *stepClock { return &stepClock{t: time.Unix(1_000_000, 0)} }

func (c *stepClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeDoer struct {
	status int
	body   string
}

func (f fakeDoer) Do(*http.Request) (*http.Response, error) {
	return &http.Response{
		Header:     http.Header{},
		StatusCode: f.status,
		Body:       io.NopCloser(strings.NewReader(f.body)),
	}, nil
}

func (f fakeDoer) RoundTrip(r *http.Request) (*http.Response, error) { return f.Do(r) }

func (f fakeDoer) client() *http.Client { return &http.Client{Transport: f} }

type doerTransport struct{ httpDoer }

func (d doerTransport) RoundTrip(r *http.Request) (*http.Response, error) { return d.Do(r) }

func clientOver(d httpDoer) *http.Client { return &http.Client{Transport: doerTransport{d}} }

func newTestKey(t *testing.T) *age.X25519Identity {
	t.Helper()
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return key
}

// newTestManager builds a manager over stateDir. Managers sharing a state
// dir must share the key, or they cannot read each other's files.
func newTestManager(t *testing.T, stateDir string, key *age.X25519Identity) *Manager {
	t.Helper()
	m := NewManager(stateDir, []age.Identity{key}, key.Recipient(), log.New(os.Stderr, "test: ", 0))
	m.cooldowns.slack = func() time.Duration { return 0 }
	t.Cleanup(func() { _ = m.Stop() })
	return m
}

var testCfg = Config{
	Name:     "prov",
	TokenURL: "https://token.invalid/oauth/token",
	ClientID: "client-1",
}

// TestRefreshAdoptsRotatedDiskTokens is the split-brain self-heal: our
// refresh token was rotated away by another process, the endpoint rejects
// ours permanently, but the other process persisted its success — so
// Refresh must adopt the disk tokens instead of failing.
func TestRefreshAdoptsRotatedDiskTokens(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	if err := m.Register(testCfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600}); err != nil {
		t.Fatalf("register: %v", err)
	}

	// Another process rotates the tokens on disk behind our back.
	other := newTestManager(t, dir, key)
	if err := other.Register(testCfg, Tokens{AccessToken: "A2", RefreshToken: "R2", ExpiresIn: 3600}); err != nil {
		t.Fatalf("rotate on disk: %v", err)
	}

	// The endpoint permanently rejects our (stale) refresh token.
	m.httpClient = clientOver(fakeDoer{status: 400, body: `{"error":"invalid_grant"}`})

	tok, err := m.Refresh("prov")
	if err != nil {
		t.Fatalf("refresh should self-heal from disk, got error: %v", err)
	}
	if tok != "A2" {
		t.Fatalf("refresh returned %q, want disk-rotated access token A2", tok)
	}
	if got, _ := m.Get("prov"); got != "A2" {
		t.Fatalf("in-memory cache holds %q after self-heal, want A2", got)
	}
}

// TestRefreshPermanentWhenDiskUnchanged: with no newer disk state the
// permanent rejection must surface, not be masked by the self-heal path.
func TestRefreshPermanentWhenDiskUnchanged(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	if err := m.Register(testCfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	m.httpClient = clientOver(fakeDoer{status: 400, body: `{"error":"invalid_grant"}`})

	if _, err := m.Refresh("prov"); !errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("want ErrRefreshPermanent, got %v", err)
	}
}

// TestRefreshSuccessRotatesDisk: the ordinary path still persists what the
// endpoint returns.
func TestRefreshSuccessRotatesDisk(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	if err := m.Register(testCfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	m.httpClient = clientOver(fakeDoer{status: 200, body: `{"access_token":"A2","refresh_token":"R2","expires_in":3600}`})

	tok, err := m.Refresh("prov")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if tok != "A2" {
		t.Fatalf("refresh returned %q, want A2", tok)
	}

	// A fresh manager loading from disk must see the rotated pair.
	reader := newTestManager(t, dir, key)
	if err := reader.Start(); err != nil {
		t.Fatalf("start reader: %v", err)
	}
	if got, err := reader.Get("prov"); err != nil || got != "A2" {
		t.Fatalf("disk state after refresh: got %q, %v; want A2", got, err)
	}
}

// tokenAwareDoer answers per refresh_token: accepted tokens get a fresh
// pair, everything else is rejected the way Authelia rejects a token it has
// no record of.
type tokenAwareDoer struct {
	accept map[string]string // refresh token -> JSON response
	seen   []string
}

func (d *tokenAwareDoer) Do(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	form, _ := url.ParseQuery(string(body))
	sent := form.Get("refresh_token")
	d.seen = append(d.seen, sent)

	if resp, ok := d.accept[sent]; ok {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(resp))}, nil
	}
	return &http.Response{
		StatusCode: 400,
		Body: io.NopCloser(strings.NewReader(
			`{"error":"invalid_grant","error_description":"The refresh token has not been found"}`)),
	}, nil
}

// A refresh token that has been exchanged once is spent. Presenting it again
// can trip the provider's reuse detection and revoke the whole grant, so a
// refusal of the current token never sends its predecessor.
func TestARefusedRefreshNeverSendsTheTokenItReplaced(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	if err := m.Register(testCfg, Tokens{AccessToken: "A0", RefreshToken: "R0", ExpiresIn: 600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	doer := &tokenAwareDoer{accept: map[string]string{
		"R0": `{"access_token":"A1","refresh_token":"R1","expires_in":600}`,
	}}
	m.httpClient = clientOver(doer)
	if _, err := m.Refresh(testCfg.Name); err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	delete(doer.accept, "R0")
	if _, err := m.Refresh(testCfg.Name); !errors.Is(err, ErrRefreshPermanent) {
		t.Fatalf("err = %v, want ErrRefreshPermanent", err)
	}
	if len(doer.seen) != 2 || doer.seen[0] != "R0" || doer.seen[1] != "R1" {
		t.Fatalf("token attempts = %v, want [R0 R1]", doer.seen)
	}
	raw, err := os.ReadFile(m.filePath(testCfg.Name))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "refresh_token_prev") {
		t.Fatal("a spent refresh token is still kept on disk")
	}
}

func TestAFileWithAStoredPredecessorStillLoads(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	if err := m.Register(testCfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 600}); err != nil {
		t.Fatalf("register: %v", err)
	}
	path := m.filePath(testCfg.Name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	prev, err := secrets.EncryptValue("R0", key.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte("refresh_token_prev = \""+prev+"\"\n"), raw...), 0600); err != nil {
		t.Fatal(err)
	}
	_, tok, _, err := m.loadFile(path)
	if err != nil || tok.refresh != "R1" || tok.access != "A1" {
		t.Fatalf("load = %q %q, %v", tok.access, tok.refresh, err)
	}
}
