//go:build linux

package credserve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/jack-work/hush/internal/oauth"
	"github.com/jack-work/hush/internal/secrets"
)

const (
	staticName   = "fakelabs-key"
	staticSecret = "fk-test-0f3a9c27d4e8b615a2c9"
)

type staticRig struct {
	t        *testing.T
	key      *age.X25519Identity
	cfg      *Config
	stateDir string
	srv      *Server
	logs     *syncBuffer
	clients  map[string]*http.Client
}

func staticConfig(t *testing.T, key *age.X25519Identity) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(fmt.Sprintf(`
recipient = %q
allow_user = "hush"

[instances.%s]
kind = "static"
lease = "10m"
exclusive = true

[instances.other-key]
kind = "static"
exclusive = true

[instances.plan-seat]
kind = "refresh_token"
authorize_url = "https://plan.example/oauth/authorize"
token_url = "https://plan.example/oauth/token"
redirect_uri = "https://plan.example/callback"
client_id = "client-1"

[principals.gateway]
users = ["gateway"]
credentials = [%q, "plan-seat"]

[principals.drop]
users = ["user1"]
login = true
`, key.Recipient().String(), staticName, staticName)))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newStaticRig(t *testing.T) *staticRig {
	t.Helper()
	key, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	r := &staticRig{t: t, key: key, stateDir: t.TempDir(), logs: &syncBuffer{}}
	r.cfg = staticConfig(t, key)
	r.start()
	return r
}

func (r *staticRig) start() {
	t := r.t
	uid := uint32(os.Getuid())
	mgr := oauth.NewManager(r.stateDir, []age.Identity{r.key}, r.key.Recipient(), log.New(r.logs, "", 0))
	if err := mgr.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Stop() })
	r.srv = NewServer(r.cfg, mgr, uid, log.New(r.logs, "", 0))
	r.srv.SetPrincipals(map[string]PrincipalAuth{
		"gateway": {Name: "gateway", UIDs: map[uint32]bool{uid: true}, Credentials: map[string]bool{staticName: true, "plan-seat": true}},
		"drop":    {Name: "drop", UIDs: map[uint32]bool{uid: true}, Credentials: map[string]bool{}, Login: true},
	}, true)
	r.srv.SetSecretDir(filepath.Join(r.stateDir, "secret"), []age.Identity{r.key})
	dir, err := os.MkdirTemp("", "credsock-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	hs := r.srv.HTTPServer()
	t.Cleanup(func() { hs.Close() })
	r.clients = map[string]*http.Client{}
	for _, p := range []string{"owner", "gateway", "drop"} {
		sock := filepath.Join(dir, p+".sock")
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		if p != "owner" {
			ln = PrincipalListener(ln, p)
		}
		go hs.Serve(ln)
		r.clients[p] = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		}}
	}
}

func (r *staticRig) do(on, method, path, body string) answer {
	r.t.Helper()
	req, err := http.NewRequest(method, "http://hush"+path, strings.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	res, err := r.clients[on].Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	a := answer{status: res.StatusCode, raw: string(raw)}
	_ = json.Unmarshal(raw, &a)
	return a
}

func (r *staticRig) put(on, name, secret string) answer {
	r.t.Helper()
	body, _ := json.Marshal(map[string]string{"secret": secret})
	return r.do(on, http.MethodPut, "/secret/"+name, string(body))
}

func TestStaticSecretPutOnTheDropBoxIsServedToItsPrincipal(t *testing.T) {
	r := newStaticRig(t)
	a := r.put("drop", staticName, staticSecret)
	if a.status != 200 || strings.Contains(a.raw, staticSecret) {
		t.Fatalf("put: %d %q", a.status, a.raw)
	}
	before := time.Now()
	got := r.do("gateway", http.MethodGet, "/cred/"+staticName, "")
	if got.status != 200 || got.Token != staticSecret || got.Name != staticName {
		t.Fatalf("serve: %d %q", got.status, got.raw)
	}
	if left := time.Unix(got.Expiry, 0).Sub(before); left < 9*time.Minute || left > 11*time.Minute {
		t.Fatalf("expires_at is %s away, want the 10m lease", left)
	}
	if back := r.do("drop", http.MethodGet, "/cred/"+staticName, ""); back.status != 403 || strings.Contains(back.raw, staticSecret) {
		t.Fatalf("the drop box read the secret back: %d %q", back.status, back.raw)
	}
	disk, err := os.ReadFile(filepath.Join(r.stateDir, "secret", staticName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), staticSecret) || !secrets.IsEncrypted(strings.TrimSpace(string(disk))) {
		t.Fatalf("the secret is not sealed on disk: %q", disk)
	}
	if fi, _ := os.Stat(filepath.Join(r.stateDir, "secret", staticName)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	if strings.Contains(r.logs.String(), staticSecret) {
		t.Fatalf("the secret reached the log: %q", r.logs.String())
	}
}

func TestStaticSecretIsServedAfterARestartAndReplacedByTheNextPut(t *testing.T) {
	r := newStaticRig(t)
	if a := r.put("owner", staticName, staticSecret); a.status != 200 {
		t.Fatalf("owner put: %d %q", a.status, a.raw)
	}
	r.start()
	if got := r.do("gateway", http.MethodGet, "/cred/"+staticName, ""); got.Token != staticSecret {
		t.Fatalf("after restart: %d %q", got.status, got.raw)
	}
	if a := r.put("drop", staticName, staticSecret+"-rotated"); a.status != 200 {
		t.Fatalf("second put: %d %q", a.status, a.raw)
	}
	if got := r.do("gateway", http.MethodGet, "/cred/"+staticName, ""); got.Token != staticSecret+"-rotated" {
		t.Fatalf("after rotation: %d %q", got.status, got.raw)
	}
}

func TestStaticWithoutASecretIsStaleUntilOneIsPut(t *testing.T) {
	r := newStaticRig(t)
	a := r.do("gateway", http.MethodGet, "/cred/"+staticName, "")
	if a.status != 503 || a.Error != "credential_stale" || a.Reason != reasonSignIn {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
	var st map[string]credStatus
	if err := json.Unmarshal([]byte(r.do("owner", http.MethodGet, "/status", "").raw), &st); err != nil {
		t.Fatal(err)
	}
	if st[staticName].State != stateStale || st[staticName].Kind != KindStatic {
		t.Fatalf("status %+v", st[staticName])
	}
	if refresh := r.do("owner", http.MethodPost, "/refresh/"+staticName, ""); refresh.status != 403 || refresh.Error != "not_granted" {
		t.Fatalf("refresh of an exclusive key on the owner socket: %d %q", refresh.status, refresh.raw)
	}
	r.put("drop", staticName, staticSecret)
	if err := json.Unmarshal([]byte(r.do("owner", http.MethodGet, "/status", "").raw), &st); err != nil {
		t.Fatal(err)
	}
	if st[staticName].State != stateOK || strings.Contains(fmt.Sprint(st), staticSecret) {
		t.Fatalf("status after put %+v", st[staticName])
	}
	if refresh := r.do("owner", http.MethodPost, "/refresh/"+staticName, ""); refresh.status != 403 || strings.Contains(refresh.raw, staticSecret) {
		t.Fatalf("refresh after a put, on the owner socket: %d %q", refresh.status, refresh.raw)
	}
}

func TestStaticPutRefusals(t *testing.T) {
	r := newStaticRig(t)
	r.put("drop", staticName, staticSecret)
	ok := `{"secret":"fk-replacement-value-1234"}`
	cases := []struct {
		name, on, method, path, body string
		status                       int
	}{
		{"a principal without login", "gateway", http.MethodPut, "/secret/" + staticName, ok, 404},
		{"POST", "drop", http.MethodPost, "/secret/" + staticName, ok, 405},
		{"GET", "drop", http.MethodGet, "/secret/" + staticName, "", 405},
		{"an OAuth instance", "drop", http.MethodPut, "/secret/plan-seat", ok, 404},
		{"an unknown instance", "drop", http.MethodPut, "/secret/nope", ok, 404},
		{"a path below the name", "drop", http.MethodPut, "/secret/" + staticName + "/x", ok, 404},
		{"a query", "drop", http.MethodPut, "/secret/" + staticName + "?x=1", ok, 400},
		{"no body", "drop", http.MethodPut, "/secret/" + staticName, "", 400},
		{"not JSON", "drop", http.MethodPut, "/secret/" + staticName, "fk-raw-value", 400},
		{"an empty secret", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":""}`, 400},
		{"another field", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":"fk-abcdefgh","lease":"1h"}`, 400},
		{"a space", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":"fk abcdefgh"}`, 400},
		{"a newline", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":"fk-abc\ndefgh"}`, 400},
		{"a non-ASCII byte", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":"fk-abcdéfgh"}`, 400},
		{"over 8 KiB", "drop", http.MethodPut, "/secret/" + staticName, `{"secret":"` + strings.Repeat("k", maxSecretLen+1) + `"}`, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if a := r.do(c.on, c.method, c.path, c.body); a.status != c.status {
				t.Fatalf("got %d %q, want %d", a.status, a.raw, c.status)
			}
		})
	}
	if got := r.do("gateway", http.MethodGet, "/cred/"+staticName, ""); got.Token != staticSecret {
		t.Fatalf("a refused put changed the secret: %q", got.raw)
	}
	if _, err := os.Stat(filepath.Join(r.stateDir, "secret", "plan-seat")); !os.IsNotExist(err) {
		t.Fatalf("a put to an OAuth instance wrote a file: %v", err)
	}
	if a := r.put("drop", staticName, strings.Repeat("k", maxSecretLen)); a.status != 200 {
		t.Fatalf("an 8 KiB secret: %d %q", a.status, a.raw)
	}
}

func TestStaticSecretSealedToAnotherIdentityIsUnreadableNotStale(t *testing.T) {
	r := newStaticRig(t)
	stranger, _ := age.GenerateX25519Identity()
	sealed, err := secrets.EncryptValue(staticSecret, stranger.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.stateDir, "secret"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stateDir, "secret", staticName), []byte(sealed+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := r.do("gateway", http.MethodGet, "/cred/"+staticName, "")
	if a.status != 503 || a.Error != "secret_unreadable" || strings.Contains(a.raw, staticSecret) {
		t.Fatalf("got %d %q", a.status, a.raw)
	}
	if strings.Contains(r.logs.String(), staticSecret) {
		t.Fatalf("the secret reached the log")
	}
}

func TestStaticConfigValidation(t *testing.T) {
	key, _ := age.GenerateX25519Identity()
	parse := func(instance string) error {
		_, err := ParseConfig([]byte(fmt.Sprintf("recipient = %q\nallow_user = \"hush\"\n[instances.k]\n%s\n", key.Recipient().String(), instance)))
		return err
	}
	ex := "\n" + `exclusive = true`
	for _, good := range []string{`kind = "static"` + ex, `kind = "static"` + "\n" + `lease = "1m"` + ex, `kind = "static"` + "\n" + `lease = "24h"` + ex} {
		if err := parse(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		`kind = "static"`,
		`kind = "static"` + "\n" + `lease = "10m"`,
		`kind = "static"` + "\n" + `exclusive = false`,
		`kind = "static"` + "\n" + `token_url = "https://plan.example/token"`,
		`kind = "static"` + "\n" + `client_id = "c"`,
		`kind = "static"` + "\n" + `command = ["/bin/true"]`,
		`kind = "static"` + "\n" + `lease = "59s"`,
		`kind = "static"` + "\n" + `lease = "25h"`,
		`kind = "static"` + "\n" + `lease = "soon"`,
		`kind = "exec"` + "\n" + `command = ["/bin/true"]` + "\n" + `lease = "10m"`,
		`kind = "copilot"` + "\n" + `client_id = "c"` + "\n" + `device_url = "https://g.example/d"` + "\n" + `github_token_url = "https://g.example/t"` + "\n" + `token_url = "https://g.example/c"` + "\n" + `lease = "10m"`,
	} {
		if err := parse(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestConsentGrantsNeverReachAStaticSecret(t *testing.T) {
	r := newStaticRig(t)
	path, put := consentFile(t)
	put(grantsFile(grantRow("gateway", "other-key", time.Hour), grantRow("drop", staticName, time.Hour), grantRow("drop", "plan-seat", time.Hour)))
	r.cfg.ConsentGrants = path
	r.put("drop", staticName, staticSecret)
	r.put("drop", "other-key", staticSecret+"-other")
	for _, c := range []struct{ on, name string }{{"gateway", "other-key"}, {"drop", staticName}} {
		if a := r.do(c.on, http.MethodGet, "/cred/"+c.name, ""); a.status != 403 || a.Error != "not_granted" || strings.Contains(a.raw, staticSecret) {
			t.Fatalf("a consent row gave %s %s: %d %q", c.on, c.name, a.status, a.raw)
		}
	}
	if a := r.do("drop", http.MethodGet, "/cred/plan-seat", ""); a.Error != "credential_stale" {
		t.Fatalf("the consent row for an OAuth instance did not pass the grant check: %d %q", a.status, a.raw)
	}
}

func TestAStaticKeyIsNeverGrantedToTheBuiltinPrincipals(t *testing.T) {
	key, _ := age.GenerateX25519Identity()
	for _, builtin := range []string{"cred", "drop"} {
		_, err := ParseConfig([]byte(fmt.Sprintf(`
recipient = %q
allow_user = "hush"

[instances.k]
kind = "static"
exclusive = true

[principals.%s]
users = ["fig"]
credentials = ["k"]
`, key.Recipient().String(), builtin)))
		if err == nil || !strings.Contains(err.Error(), "exclusive") {
			t.Errorf("a static key listed for the builtin %s principal: %v", builtin, err)
		}
	}
}
