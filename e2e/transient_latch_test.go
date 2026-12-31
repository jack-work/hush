//go:build !windows

package e2e

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jack-work/hush/client"
)

type refreshIssuer struct {
	mu     sync.Mutex
	tokens []string
}

func (r *refreshIssuer) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	raw, _ := io.ReadAll(req.Body)
	form, _ := url.ParseQuery(string(raw))
	r.mu.Lock()
	r.tokens = append(r.tokens, form.Get("refresh_token"))
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"access_token":"A2","refresh_token":"R2","expires_in":3600}`)
}

func (r *refreshIssuer) posts() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.tokens...)
}

func (w *world) latchOnDisk(t *testing.T, name, reason string) {
	t.Helper()
	path := filepath.Join(w.base, "state", "hush", "oauth", name+".toml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	head, rest, _ := strings.Cut(string(raw), "\n")
	latched := head + "\nrelogin_required = \"" + reason + "\"\n" + rest
	if err := os.WriteFile(path, []byte(latched), 0600); err != nil {
		t.Fatal(err)
	}
}

func (w *world) restartAgent(t *testing.T, running interface{ Wait() error }) {
	t.Helper()
	if out, err := w.command("down").CombinedOutput(); err != nil {
		t.Fatalf("hush down: %v\n%s", err, out)
	}
	running.Wait()
}

func TestRestartDropsALatchLeftByATransientRefusalAndRefreshWorks(t *testing.T) {
	iss := &refreshIssuer{}
	srv := httptest.NewServer(iss)
	t.Cleanup(srv.Close)

	w := newWorld(t)
	agent := w.startAgent(t)
	err := w.client().OAuthRegister(client.OAuthRegisterRequest{
		Name: "prov", TokenURL: srv.URL, ClientID: "client-1",
		AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600,
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	w.restartAgent(t, agent)

	w.latchOnDisk(t, "prov", "token endpoint 429: temporarily_unavailable: Too many requests. Try again later.")
	agent = w.startAgent(t)
	defer w.command("down").Run()

	path := filepath.Join(w.base, "state", "hush", "oauth", "prov.toml")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		raw, _ := os.ReadFile(path)
		if !strings.Contains(string(raw), "relogin") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent started over the latch and left it:\n%s", raw)
		}
	}
	if got := iss.posts(); len(got) != 0 {
		t.Fatalf("starting POSTed %v", got)
	}
	out, err := w.command("oauth", "refresh", "prov").Output()
	if err != nil || strings.TrimSpace(string(out)) != "A2" {
		t.Fatalf("hush oauth refresh = %q, %v; want A2", out, err)
	}
	if got := iss.posts(); len(got) != 1 || got[0] != "R1" {
		t.Fatalf("issuer saw %v, want one POST with R1", got)
	}
	w.restartAgent(t, agent)
}

func TestRestartKeepsATerminalLatchAndPostsNothing(t *testing.T) {
	for _, reason := range []string{
		"token endpoint 400: invalid_grant",
		"token endpoint 401: invalid_client",
	} {
		iss := &refreshIssuer{}
		srv := httptest.NewServer(iss)

		w := newWorld(t)
		agent := w.startAgent(t)
		err := w.client().OAuthRegister(client.OAuthRegisterRequest{
			Name: "prov", TokenURL: srv.URL, ClientID: "client-1",
			AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 3600,
		})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		w.restartAgent(t, agent)
		w.latchOnDisk(t, "prov", reason)
		agent = w.startAgent(t)

		if out, err := w.command("oauth", "refresh", "prov").CombinedOutput(); err == nil {
			t.Fatalf("%s: refresh succeeded with %q", reason, out)
		}
		raw, _ := os.ReadFile(filepath.Join(w.base, "state", "hush", "oauth", "prov.toml"))
		if !strings.Contains(string(raw), reason) {
			t.Fatalf("%s: the latch is gone:\n%s", reason, raw)
		}
		if got := iss.posts(); len(got) != 0 {
			t.Fatalf("%s: issuer saw %v", reason, got)
		}
		w.restartAgent(t, agent)
		srv.Close()
	}
}
