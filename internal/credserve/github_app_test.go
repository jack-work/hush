//go:build linux

package credserve

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
)

const (
	fakeAppID          = "424242"
	fakeInstallationID = "9090901"
)

type fakeGitHub struct {
	t      *testing.T
	pub    *rsa.PublicKey
	mu     sync.Mutex
	mode   string
	calls  int
	paths  []string
	bodies []map[string]any
	ts     *httptest.Server
}

func (f *fakeGitHub) setMode(m string) {
	f.mu.Lock()
	f.mode = m
	f.mu.Unlock()
}

func (f *fakeGitHub) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.paths = append(f.paths, r.Method+" "+r.URL.Path)
	if r.Header.Get("X-GitHub-Api-Version") != githubAPIVersion || r.Header.Get("Accept") != "application/vnd.github+json" {
		f.t.Errorf("headers: %v", r.Header)
	}
	if err := f.checkJWT(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); err != nil {
		f.t.Errorf("jwt: %v", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.bodies = append(f.bodies, body)
	w.Header().Set("X-GitHub-Request-Id", fmt.Sprintf("FAKE:%04d", f.calls))
	perms := map[string]string{"metadata": "read"}
	if asked, ok := body["permissions"].(map[string]any); ok {
		for k, v := range asked {
			perms[k], _ = v.(string)
		}
	}
	answer := map[string]any{
		"token":                fmt.Sprintf("ghs_fake%d", f.calls),
		"expires_at":           time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"permissions":          perms,
		"repository_selection": "all",
	}
	if repos, ok := body["repositories"].([]any); ok {
		answer["repository_selection"] = "selected"
		var list []map[string]string
		for _, r := range repos {
			list = append(list, map[string]string{"name": r.(string)})
		}
		answer["repositories"] = list
	}
	switch f.mode {
	case "refused":
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"message":"A JSON web token could not be decoded"}`)
		return
	case "down":
		w.WriteHeader(http.StatusBadGateway)
		return
	case "over":
		perms["issues"] = "write"
	case "admin-level":
		perms["administration"] = "admin"
	case "wide":
		answer["repository_selection"] = "all"
	case "far":
		answer["expires_at"] = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	case "short":
		answer["expires_at"] = time.Now().Add(10 * time.Second).UTC().Format(time.RFC3339)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(answer)
}

func (f *fakeGitHub) checkJWT(tok string) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d parts", len(parts))
	}
	head, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(head) != `{"alg":"RS256","typ":"JWT"}` {
		return fmt.Errorf("header %s", head)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iat int64           `json:"iat"`
		Exp int64           `json:"exp"`
		Iss json.RawMessage `json:"iss"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	if string(c.Iss) != fakeAppID {
		return fmt.Errorf("iss %s", c.Iss)
	}
	if c.Exp-c.Iat != 600 {
		return fmt.Errorf("iat %d exp %d", c.Iat, c.Exp)
	}
	return nil
}

type grig struct {
	t     *testing.T
	gh    *fakeGitHub
	srv   *Server
	logs  *syncBuffer
	socks map[string]*http.Client
	key   string
}

func writeAppKey(t *testing.T, dir string, pkcs8 bool) (string, *rsa.PublicKey) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}
	if pkcs8 {
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		block = &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	path := filepath.Join(dir, "app.private-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, &k.PublicKey
}

func newGitHubAppRig(t *testing.T, pkcs8 bool) *grig {
	t.Helper()
	dir := t.TempDir()
	keyPath, pub := writeAppKey(t, dir, pkcs8)
	g := &grig{t: t, logs: &syncBuffer{}, key: keyPath, socks: map[string]*http.Client{}}
	g.gh = &fakeGitHub{t: t, pub: pub, mode: "ok"}
	g.gh.ts = httptest.NewTLSServer(g.gh)
	t.Cleanup(g.gh.ts.Close)
	id, _ := age.GenerateX25519Identity()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`
recipient = %q
allow_user = "me"

[instances.gh-admin]
kind = "github-app"
app_id = %q
installation_id = %q
key_file = %q
api_url = %q
audit = true
exclusive = true
permissions = { administration = "write", contents = "write", metadata = "read" }

[instances.gh-release]
kind = "github-app"
app_id = %q
installation_id = %q
key_file = %q
api_url = "%s/"
exclusive = true
permissions = { contents = "write" }
repositories = ["alpha-repo", "beta-repo"]

[instances.plain]
kind = "exec"
command = ["/bin/true"]

[principals.gw]
users = ["me"]
credentials = ["gh-admin", "gh-release", "plain"]
refresh = true

[principals.other]
users = ["me"]
credentials = ["plain"]
`, id.Recipient().String(), fakeAppID, fakeInstallationID, keyPath, g.gh.ts.URL, fakeAppID, fakeInstallationID, keyPath, g.gh.ts.URL)))
	if err != nil {
		t.Fatal(err)
	}
	g.srv = NewServer(cfg, nil, uint32(os.Getuid()), log.New(g.logs, "", 0))
	ps, err := ResolvePrincipals(cfg, lookupForTest)
	if err != nil {
		t.Fatal(err)
	}
	g.srv.SetPrincipals(ps, true)
	pool := x509.NewCertPool()
	pool.AddCert(g.gh.ts.Certificate())
	g.srv.MintClient = FencedClient(cfg.EgressHosts(), pool)
	sockDir, err := os.MkdirTemp("", "ghsock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	hs := g.srv.HTTPServer()
	t.Cleanup(func() { hs.Close() })
	for _, label := range []string{"gw", "other", "owner"} {
		sock := filepath.Join(sockDir, label+".sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if label != "owner" {
			ln = PrincipalListener(ln, label)
		}
		go hs.Serve(ln)
		g.socks[label] = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		}}
	}
	return g
}

func (g *grig) on(sock, method, path string, header ...string) answer {
	g.t.Helper()
	req, _ := http.NewRequest(method, "http://minter"+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := g.socks[sock].Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	a := answer{status: res.StatusCode, raw: string(body)}
	_ = json.Unmarshal(body, &a)
	return a
}

func (g *grig) do(method, path string) answer {
	g.t.Helper()
	return g.on("gw", method, path)
}

func narrowQuery(doc string) string { return "?narrow=" + url.QueryEscape(doc) }

func (g *grig) noSecretsLogged() {
	g.t.Helper()
	logs := g.logs.String()
	if strings.Contains(logs, "ghs_fake") || strings.Contains(logs, "eyJ") || strings.Contains(logs, "PRIVATE KEY") {
		g.t.Fatalf("a token, the JWT or the key reached the log: %s", logs)
	}
}

func TestGitHubAppMintsANarrowedInstallationToken(t *testing.T) {
	g := newGitHubAppRig(t, false)
	a := g.do(http.MethodGet, "/cred/gh-admin")
	if a.status != 200 || a.Token != "ghs_fake1" || a.Name != "gh-admin" {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
	if left := time.Until(time.Unix(a.Expiry, 0)); left < 59*time.Minute {
		t.Fatalf("expires_at %s away", left)
	}
	if b := g.do(http.MethodGet, "/cred/gh-admin"); b.Token != "ghs_fake1" || g.gh.count() != 1 {
		t.Fatalf("a cached token was minted again: %q, calls %d", b.raw, g.gh.count())
	}
	r := g.do(http.MethodGet, "/cred/gh-release")
	if r.status != 200 || r.Token != "ghs_fake2" {
		t.Fatalf("release: %d %q", r.status, r.raw)
	}
	want := "POST /app/installations/" + fakeInstallationID + "/access_tokens"
	if g.gh.paths[0] != want || g.gh.paths[1] != want {
		t.Fatalf("paths %v", g.gh.paths)
	}
	admin, _ := json.Marshal(g.gh.bodies[0])
	if string(admin) != `{"permissions":{"administration":"write","contents":"write","metadata":"read"}}` {
		t.Fatalf("admin body %s", admin)
	}
	release, _ := json.Marshal(g.gh.bodies[1])
	if string(release) != `{"permissions":{"contents":"write"},"repositories":["alpha-repo","beta-repo"]}` {
		t.Fatalf("release body %s", release)
	}
	if !strings.Contains(g.logs.String(), "cred: gh-admin: minted an installation token until") || !strings.Contains(g.logs.String(), "(request FAKE:0001)") {
		t.Fatalf("no mint line: %s", g.logs.String())
	}
	g.noSecretsLogged()
}

func TestGitHubAppJWTIsBackdatedAndLivesTenMinutes(t *testing.T) {
	path, pub := writeAppKey(t, t.TempDir(), false)
	key, err := readAppKey(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2031, 4, 5, 6, 7, 8, 0, time.UTC)
	tok, err := appJWT(key, fakeAppID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&fakeGitHub{pub: pub}).checkJWT(tok); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if want := fmt.Sprintf(`{"iat":%d,"exp":%d,"iss":%s}`, now.Unix()-60, now.Unix()+540, fakeAppID); string(raw) != want {
		t.Fatalf("claims %s, want %s", raw, want)
	}
}

func TestGitHubAppAcceptsAPKCS8Key(t *testing.T) {
	g := newGitHubAppRig(t, true)
	if a := g.do(http.MethodGet, "/cred/gh-admin"); a.status != 200 || a.Token != "ghs_fake1" {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
}

func TestGitHubAppMintsAgainNearExpiryAndOnRefresh(t *testing.T) {
	g := newGitHubAppRig(t, false)
	g.do(http.MethodGet, "/cred/gh-admin")
	g.gh.setMode("far")
	g.srv.Now = func() time.Time { return time.Now().Add(3590 * time.Second) }
	if a := g.do(http.MethodGet, "/cred/gh-admin"); a.Token != "ghs_fake2" {
		t.Fatalf("a token within the serve floor of expiry was served again: %q", a.raw)
	}
	g.srv.Now = time.Now
	if a := g.do(http.MethodPost, "/refresh/gh-admin"); a.status != 200 {
		t.Fatalf("refresh: %d %q", a.status, a.raw)
	}
	if a := g.do(http.MethodGet, "/cred/gh-admin"); a.Token != "ghs_fake3" || g.gh.count() != 3 {
		t.Fatalf("refresh did not mint: %q, calls %d", a.raw, g.gh.count())
	}
}

func TestGitHubAppRefusalFailsPacedAndShowsInStatus(t *testing.T) {
	g := newGitHubAppRig(t, false)
	g.gh.setMode("refused")
	a := g.do(http.MethodGet, "/cred/gh-admin")
	if a.status != http.StatusBadGateway || a.Reason != errAppRefused.Error() {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
	if b := g.do(http.MethodGet, "/cred/gh-admin"); b.status != http.StatusBadGateway || g.gh.count() != 1 {
		t.Fatalf("a refusal was retried inside the pacing interval: %q, calls %d", b.raw, g.gh.count())
	}
	st := g.srv.status()["gh-admin"]
	if st.State != stateFailing || st.Reason != errAppRefused.Error() || st.Kind != KindGitHubApp {
		t.Fatalf("status %+v", st)
	}
	if !strings.Contains(g.logs.String(), "cred: gh-admin: github answered 401 (request FAKE:0001)") {
		t.Fatalf("no refusal line: %s", g.logs.String())
	}
	g.gh.setMode("ok")
	g.srv.Now = func() time.Time { return time.Now().Add(DefaultMinRefreshInterval + time.Second) }
	if c := g.do(http.MethodGet, "/cred/gh-admin"); c.status != 200 {
		t.Fatalf("no recovery after the pacing interval: %q", c.raw)
	}
	g.noSecretsLogged()
}

func TestGitHubAppRefusesAnAnswerBeyondWhatItAsked(t *testing.T) {
	for mode, want := range map[string]string{
		"over":        "granting issues=write beyond the asked permissions",
		"admin-level": "granting administration=admin beyond the asked permissions",
	} {
		g := newGitHubAppRig(t, false)
		g.gh.setMode(mode)
		a := g.do(http.MethodGet, "/cred/gh-admin")
		if a.status != http.StatusBadGateway || a.Reason != errAppOvergrant.Error() || a.Token != "" {
			t.Fatalf("%s: got %d %q", mode, a.status, a.raw)
		}
		if !strings.Contains(g.logs.String(), want) {
			t.Fatalf("%s: no %q in %s", mode, want, g.logs.String())
		}
		g.noSecretsLogged()
	}
	g := newGitHubAppRig(t, false)
	g.gh.setMode("wide")
	if a := g.do(http.MethodGet, "/cred/gh-release"); a.status != http.StatusBadGateway || a.Reason != errAppOvergrant.Error() {
		t.Fatalf("wide: got %d %q", a.status, a.raw)
	}
}

func TestGitHubAppRefusesAShortLivedOrMissingAnswer(t *testing.T) {
	for _, mode := range []string{"short", "down"} {
		g := newGitHubAppRig(t, false)
		g.gh.setMode(mode)
		if a := g.do(http.MethodGet, "/cred/gh-admin"); a.status != http.StatusBadGateway || a.Reason != errAppTransient.Error() {
			t.Fatalf("%s: got %d %q", mode, a.status, a.raw)
		}
	}
}

func TestGitHubAppKeyFileMustBePrivate(t *testing.T) {
	g := newGitHubAppRig(t, false)
	if err := os.Chmod(g.key, 0o644); err != nil {
		t.Fatal(err)
	}
	a := g.do(http.MethodGet, "/cred/gh-admin")
	if a.status != http.StatusBadGateway || a.Reason != errAppKey.Error() || g.gh.count() != 0 {
		t.Fatalf("got %d %q, calls %d", a.status, a.raw, g.gh.count())
	}
	if !strings.Contains(g.logs.String(), "is writable by its group or open to others") {
		t.Fatalf("no key line: %s", g.logs.String())
	}
	g.noSecretsLogged()
}

func TestGitHubAppKeyFileMustHoldAnRSAKey(t *testing.T) {
	g := newGitHubAppRig(t, false)
	if err := os.WriteFile(g.key, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if a := g.do(http.MethodGet, "/cred/gh-admin"); a.Reason != errAppKey.Error() || g.gh.count() != 0 {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
}

func TestGitHubAppServesItsPrincipalOnly(t *testing.T) {
	g := newGitHubAppRig(t, false)
	for _, sock := range []string{"other", "owner"} {
		if a := g.on(sock, http.MethodGet, "/cred/gh-admin"); a.status != http.StatusForbidden || a.Error != "not_granted" || a.Token != "" {
			t.Fatalf("%s socket: %d %q", sock, a.status, a.raw)
		}
	}
	if g.gh.count() != 0 {
		t.Fatalf("a refused caller made hush mint: %d calls", g.gh.count())
	}
	if a := g.on("gw", http.MethodGet, "/cred/gh-admin"); a.status != 200 || a.Token != "ghs_fake1" {
		t.Fatalf("control: %d %q", a.status, a.raw)
	}
}

func TestGitHubAppNarrowsEachRequestAndCachesPerNarrowing(t *testing.T) {
	g := newGitHubAppRig(t, false)
	contents := `{"permissions":{"contents":"write"},"repositories":["beta-repo","alpha-repo"]}`
	a := g.on("gw", http.MethodGet, "/cred/gh-admin"+narrowQuery(contents), "X-Request-Id", "req-0001")
	if a.status != 200 || a.Token != "ghs_fake1" {
		t.Fatalf("narrowed: %d %q", a.status, a.raw)
	}
	body, _ := json.Marshal(g.gh.bodies[0])
	if string(body) != `{"permissions":{"contents":"write"},"repositories":["alpha-repo","beta-repo"]}` {
		t.Fatalf("access_tokens body %s", body)
	}
	if !strings.Contains(a.raw, `"narrow":{"permissions":{"contents":"write"},"repositories":["alpha-repo","beta-repo"]}`) {
		t.Fatalf("the reply does not echo the narrowing it applied: %s", a.raw)
	}
	same := `{"repositories":["alpha-repo","beta-repo"],"permissions":{"contents":"write"}}`
	if b := g.do(http.MethodGet, "/cred/gh-admin"+narrowQuery(same)); b.Token != "ghs_fake1" || g.gh.count() != 1 {
		t.Fatalf("the same narrowing minted again: %q, calls %d", b.raw, g.gh.count())
	}
	admin := `{"permissions":{"administration":"write"}}`
	if c := g.do(http.MethodGet, "/cred/gh-admin"+narrowQuery(admin)); c.Token != "ghs_fake2" {
		t.Fatalf("another narrowing: %q", c.raw)
	}
	if body, _ := json.Marshal(g.gh.bodies[1]); string(body) != `{"permissions":{"administration":"write"}}` {
		t.Fatalf("access_tokens body %s", body)
	}
	if d := g.do(http.MethodGet, "/cred/gh-admin"); d.Token != "ghs_fake3" || strings.Contains(d.raw, "narrow") {
		t.Fatalf("no narrowing is the ceiling, its own token, no echo: %q", d.raw)
	}
	if st := g.srv.status()["gh-admin"]; st.State != stateOK {
		t.Fatalf("status %+v", st)
	}
	logs := g.logs.String()
	sum := sha256.Sum256([]byte(contents))
	if want := fmt.Sprintf("cred: audit gh-admin principal=gw uid=%d -> 200 request=req-0001 narrow=sha256:%x", os.Getuid(), sum[:6]); !strings.Contains(logs, want) {
		t.Fatalf("no %q in %s", want, logs)
	}
	g.noSecretsLogged()
}

func TestGitHubAppRefusesANarrowingBeyondItsCeiling(t *testing.T) {
	g := newGitHubAppRig(t, false)
	for name, c := range map[string]struct {
		inst, query string
		status      int
		code        string
	}{
		"a permission it lacks":     {"gh-admin", narrowQuery(`{"permissions":{"issues":"write"}}`), 403, "narrow_exceeds_ceiling"},
		"a higher level":            {"gh-release", narrowQuery(`{"permissions":{"contents":"write","metadata":"write"}}`), 403, "narrow_exceeds_ceiling"},
		"a repository outside":      {"gh-release", narrowQuery(`{"permissions":{"contents":"read"},"repositories":["gamma-repo"]}`), 403, "narrow_exceeds_ceiling"},
		"no permission":             {"gh-admin", narrowQuery(`{"permissions":{}}`), 400, "invalid_narrow"},
		"an unknown key":            {"gh-admin", narrowQuery(`{"permissions":{"contents":"read"},"owner":"x"}`), 400, "invalid_narrow"},
		"not json":                  {"gh-admin", narrowQuery(`contents=write`), 400, "invalid_narrow"},
		"two values":                {"gh-admin", narrowQuery(`{"permissions":{"contents":"read"}}{}`), 400, "invalid_narrow"},
		"a repository path":         {"gh-admin", narrowQuery(`{"permissions":{"contents":"read"},"repositories":["a/b"]}`), 400, "invalid_narrow"},
		"a repository twice":        {"gh-admin", narrowQuery(`{"permissions":{"contents":"read"},"repositories":["a","A"]}`), 400, "invalid_narrow"},
		"an admin level":            {"gh-admin", narrowQuery(`{"permissions":{"administration":"admin"}}`), 400, "invalid_narrow"},
		"an unknown parameter":      {"gh-admin", "?narow=x", 400, "invalid_request"},
		"any query on another kind": {"plain", "?x=1", 400, "invalid_request"},
		"narrow twice":              {"gh-admin", narrowQuery(`{"permissions":{"contents":"read"}}`) + "&narrow=x", 400, "invalid_narrow"},
		"a kind that cannot narrow": {"plain", narrowQuery(`{"permissions":{"contents":"read"}}`), 400, "narrow_unsupported"},
		"a permission named twice":  {"gh-admin", narrowQuery(`{"permissions":{"administration":"write","administration":"read"}}`), 400, "invalid_narrow"},
		"permissions named twice":   {"gh-release", narrowQuery(`{"permissions":{"contents":"write"},"permissions":{"contents":"read"},"repositories":["alpha-repo"]}`), 400, "invalid_narrow"},
	} {
		a := g.do(http.MethodGet, "/cred/"+c.inst+c.query)
		if a.status != c.status || a.Error != c.code || a.Token != "" {
			t.Fatalf("%s: %d %q", name, a.status, a.raw)
		}
	}
	if g.gh.count() != 0 {
		t.Fatalf("a refused narrowing reached GitHub: %d calls", g.gh.count())
	}
	if !strings.Contains(g.logs.String(), "cred: REFUSED a narrowing of gh-admin: issues=write is beyond this instance's permissions") {
		t.Fatalf("no refusal line: %s", g.logs.String())
	}
}

func TestGitHubAppKeepsAFewHundredNarrowingsAtMost(t *testing.T) {
	g := newGitHubAppRig(t, false)
	for i := 0; i < maxMintedPerInstance+5; i++ {
		q := narrowQuery(fmt.Sprintf(`{"permissions":{"contents":"read"},"repositories":["repo-%d"]}`, i))
		if a := g.do(http.MethodGet, "/cred/gh-admin"+q); a.status != 200 {
			t.Fatalf("%d: %d %q", i, a.status, a.raw)
		}
	}
	g.srv.mu.Lock()
	n := len(g.srv.minted.tokens)
	g.srv.mu.Unlock()
	if n > maxMintedPerInstance {
		t.Fatalf("%d tokens cached for one instance", n)
	}
}

func TestGitHubAppEgressIsItsAPIHostOnly(t *testing.T) {
	key, _ := age.GenerateX25519Identity()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`
recipient = %q
allow_user = "gateway"

[instances.gh]
kind = "github-app"
app_id = "1"
installation_id = "2"
key_file = "/run/credentials/hush.service/gh-app-key"
exclusive = true
permissions = { contents = "read" }

[principals.gw]
users = ["gw"]
credentials = ["gh"]
`, key.Recipient().String())))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.EgressHosts(); len(got) != 1 || got[0] != "api.github.com:443" {
		t.Fatalf("egress %v", got)
	}
	if cfg.Instances["gh"].APIURL != DefaultGitHubAPIURL {
		t.Fatalf("api_url %q", cfg.Instances["gh"].APIURL)
	}
}

func TestGitHubAppConfigValidation(t *testing.T) {
	key, _ := age.GenerateX25519Identity()
	base := fmt.Sprintf("recipient = %q\nallow_user = \"gateway\"\n[instances.a]\n", key.Recipient().String())
	ok := "kind = \"github-app\"\napp_id = \"1\"\ninstallation_id = \"2\"\nkey_file = \"/k\"\nexclusive = true\npermissions = { contents = \"write\" }\n"
	gw := "[principals.gw]\nusers = [\"u\"]\ncredentials = [\"a\"]\n"
	if _, err := ParseConfig([]byte(base + ok + gw)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for name, tc := range map[string]struct{ body, want string }{
		"no app id":       {strings.Replace(ok, "app_id = \"1\"\n", "", 1), "app_id \"\" is not a GitHub App id"},
		"word app id":     {strings.Replace(ok, "\"1\"", "\"one\"", 1), "is not a GitHub App id"},
		"no installation": {strings.Replace(ok, "installation_id = \"2\"\n", "", 1), "installation_id \"\" is not"},
		"relative key":    {strings.Replace(ok, "\"/k\"", "\"k\"", 1), "key_file must be an absolute path"},
		"no permissions":  {strings.Replace(ok, "permissions = { contents = \"write\" }\n", "", 1), "permissions is required"},
		"admin level":     {strings.Replace(ok, "\"write\" }", "\"admin\" }", 1), "must be read or write"},
		"bad permission":  {strings.Replace(ok, "contents", "Contents", 1), "is not a permission name"},
		"bad repo":        {ok + "repositories = [\"a/b\"]\n", "is not a repository name"},
		"twice repo":      {ok + "repositories = [\"a\", \"A\"]\n", "listed twice"},
		"http api":        {ok + "api_url = \"http://api.github.com\"\n", "not a plain https URL"},
		"query api":       {ok + "api_url = \"https://api.github.com/?x=1\"\n", "query or fragment"},
		"oauth field":     {ok + "client_id = \"x\"\n", "takes app_id, installation_id"},
		"command":         {ok + "command = [\"/bin/true\"]\n", "takes app_id, installation_id"},
		"app on exec":     {"kind = \"exec\"\ncommand = [\"/bin/true\"]\nkey_file = \"/k\"\n", "belong to kind \"github-app\""},
		"app on copilot":  {"kind = \"copilot\"\nclient_id = \"x\"\napp_id = \"1\"\n", "belong to kind \"github-app\""},
		"not exclusive":   {strings.Replace(ok, "exclusive = true\n", "", 1), "exclusive = true is required"},
		"builtin cred":    {ok + "[principals.cred]\nusers = [\"u\"]\ncredentials = [\"a\"]\n", "builtin cred principal is never granted one"},
		"unit grant":      {ok + gw + "[systemd]\nsocket = \"/run/hush/systemd.sock\"\n[systemd.units.\"job.service\"]\ntoken = \"a\"\n", "never by LoadCredential"},
	} {
		if !strings.Contains(tc.body, "[principals.gw]") {
			tc.body += gw
		}
		_, err := ParseConfig([]byte(base + tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

func TestGitHubAppIsNeverAConsentGrant(t *testing.T) {
	grants := filepath.Join(t.TempDir(), "grants.json")
	doc, _ := json.Marshal(map[string]any{"grants": []map[string]any{
		{"id": "g-other", "principal": "other", "credential": "gh", "expires_at": time.Now().Add(time.Hour).Unix(), "approved_by": "owner"},
	}})
	if err := os.WriteFile(grants, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	key, _ := age.GenerateX25519Identity()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`
recipient = %q
consent_grants = %q

[instances.gh]
kind = "github-app"
app_id = "1"
installation_id = "2"
key_file = "/k"
exclusive = true
permissions = { contents = "read" }

[principals.gw]
users = ["gw"]
credentials = ["gh"]

[principals.other]
users = ["other"]
`, key.Recipient().String(), grants)))
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, nil, 0, log.New(io.Discard, "", 0))
	if _, err := srv.authorizeCred(PrincipalAuth{Name: "other", Credentials: map[string]bool{}}, "gh"); err == nil {
		t.Fatal("a live consent grant reached an App instance")
	}
	if _, err := srv.authorizeCred(PrincipalAuth{Name: "gw", Credentials: map[string]bool{"gh": true}}, "gh"); err != nil {
		t.Fatalf("control: %v", err)
	}
}
