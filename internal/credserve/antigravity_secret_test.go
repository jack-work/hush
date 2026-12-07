//go:build linux

package credserve

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

const fakeSecret = "test-secret-CANARY"

func TestAntigravityClientSecretFileIsAPathOnTheAntigravityKindOnly(t *testing.T) {
	key := newRig(t, oauth.Tokens{}).key
	head := fmt.Sprintf("recipient = %q\nallow_user = 'gateway'\n", key.Recipient().String())
	cfg, err := ParseConfig([]byte(head + "[instances.gemini]\nkind = 'antigravity'\nclient_secret_file = '/run/credentials/hush-cred.service/gemini-client-secret'\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Instances["gemini"].OAuthConfig("gemini"); got.ClientSecretFile != "/run/credentials/hush-cred.service/gemini-client-secret" || !pinnedProvider(oauth.GrantAntigravity).Pinned(got) {
		t.Fatalf("oauth config %+v", got)
	}
	for name, body := range map[string]string{
		"relative": "[instances.gemini]\nkind = 'antigravity'\nclient_secret_file = 'gemini-client-secret'\n",
		"chatgpt":  "[instances.personal]\nkind = 'chatgpt'\nclient_secret_file = '/run/x'\n",
		"inline":   "[instances.gemini]\nkind = 'antigravity'\nclient_secret = 'test-secret'\n",
	} {
		if _, err := ParseConfig([]byte(head + body)); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestAntigravityLoginOnAChosenLoopbackPortExchangesOnThatRedirectWithTheSecret(t *testing.T) {
	r, _ := antigravityRig(t, oauth.Tokens{})
	r.srv.MinRefreshInterval = 0
	path := filepath.Join(t.TempDir(), "gemini-client-secret")
	if err := os.WriteFile(path, []byte(fakeSecret+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	in := r.cfg.Instances[geminiName]
	in.ClientSecretFile = path
	r.cfg.Instances[geminiName] = in
	r.mgr.SetClientSecretFile(geminiName, path)
	var forms []url.Values
	r.ep.setAnswer(func(_ int64, req *http.Request) (int, string) {
		req.ParseForm()
		forms = append(forms, req.Form)
		return 200, `{"access_token":"ya29.port","refresh_token":"1//rt-port","expires_in":3599}`
	})
	var transcript strings.Builder
	for name, tc := range map[string]struct {
		body any
		code string
	}{
		"low port":  {map[string]any{"redirect_port": 80}, "invalid_redirect_port"},
		"high port": {map[string]any{"redirect_port": 70000}, "invalid_redirect_port"},
		"zero":      {map[string]any{"redirect_port": 0}, "invalid_redirect_port"},
		"text":      {map[string]any{"redirect_port": "8085"}, "invalid_redirect_port"},
		"fraction":  {map[string]any{"redirect_port": 8085.5}, "invalid_redirect_port"},
		"exponent":  {map[string]any{"redirect_port": json.RawMessage("1e4")}, "invalid_redirect_port"},
		"uri":       {map[string]any{"redirect_uri": "https://attacker.invalid/cb"}, "redirect_fixed"},
		"host":      {map[string]any{"redirect_port": 8085, "redirect_host": "attacker.invalid"}, "redirect_fixed"},
		"path":      {map[string]any{"redirect_port": 8085, "redirect_path": "/x"}, "redirect_fixed"},
	} {
		status, reply, raw := geminiPost(t, r, "login-start", tc.body)
		transcript.WriteString(raw)
		if status != 400 || reply["error"] != tc.code {
			t.Fatalf("%s: %d %s, want 400 %s", name, status, raw, tc.code)
		}
	}
	status, started, raw := geminiPost(t, r, "login-start", map[string]any{"redirect_port": 8085})
	transcript.WriteString(raw)
	if status != 200 {
		t.Fatalf("start: %d %s", status, raw)
	}
	authorize, _ := url.Parse(started["authorize_url"].(string))
	q := authorize.Query()
	if q.Get("redirect_uri") != "http://127.0.0.1:8085/oauth2callback" || len(q) != 9 {
		t.Fatalf("authorize %v", q)
	}
	state, handle := q.Get("state"), started["handle"]
	onPort := strings.Replace(callback(state, "the-code"), "127.0.0.1:1/", "127.0.0.1:8085/", 1)
	for _, code := range []string{callback(state, "the-code"), strings.Replace(onPort, ":8085/", ":8086/", 1)} {
		if status, _, raw = geminiPost(t, r, "login-complete", map[string]any{"handle": handle, "code": code}); status != 400 {
			t.Fatalf("a callback on another redirect was taken: %d %s", status, raw)
		}
		transcript.WriteString(raw)
	}
	if len(forms) != 0 {
		t.Fatal("a refused callback spent the code")
	}
	status, _, raw = geminiPost(t, r, "login-complete", map[string]any{"handle": handle, "code": onPort})
	transcript.WriteString(raw)
	if status != 200 || len(forms) != 1 || forms[0].Get("redirect_uri") != "http://127.0.0.1:8085/oauth2callback" || forms[0].Get("client_secret") != fakeSecret {
		t.Fatalf("exchange: %d %s %v", status, raw, forms)
	}
	r.skew(50 * time.Minute)
	if a := r.get(geminiName); a.status != 200 || len(forms) != 2 || forms[1].Get("grant_type") != "refresh_token" || forms[1].Get("client_secret") != fakeSecret {
		t.Fatalf("refresh: %d %v", a.status, forms)
	}
	stored, _ := os.ReadFile(filepath.Join(r.stateDir, "oauth", geminiName+".toml"))
	for where, text := range map[string]string{"reply": transcript.String(), "log": r.logs.String(), "disk": string(stored)} {
		if strings.Contains(text, "CANARY") {
			t.Fatalf("the client secret reached the %s", where)
		}
	}

	_, started, _ = geminiPost(t, r, "login-start", map[string]any{})
	authorize, _ = url.Parse(started["authorize_url"].(string))
	if authorize.Query().Get("redirect_uri") != oauth.AntigravityRedirectURI {
		t.Fatalf("no port must keep the port-1 redirect: %v", authorize.Query())
	}
}
