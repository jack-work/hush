//go:build linux

package credserve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// deviceRig: a copilot instance whose device, GitHub and Copilot endpoints
// are the rig's fake endpoint; polls says what the GitHub token endpoint
// answers on each poll.
func deviceRig(t *testing.T, polls func(n int64) string) (*rig, *atomic.Int64) {
	t.Helper()
	r := newRig(t, seedTokens(3600))
	base := r.ep.srv.URL
	r.cfg.Instances["copilot-work"] = Instance{
		Kind: KindCopilot, ClientID: "Iv1.test", Scopes: "read:user",
		DeviceURL:      base + "/login/device/code",
		GitHubTokenURL: base + "/login/oauth/access_token",
		TokenURL:       base + "/copilot_internal/v2/token",
	}
	r.srv.LoginClient = FencedClient(r.cfg.EgressHosts(), r.ep.roots())
	r.srv.MinRefreshInterval = 0
	var pollN atomic.Int64
	r.ep.setAnswer(func(_ int64, req *http.Request) (int, string) {
		switch req.URL.Path {
		case "/login/device/code":
			return 200, `{"device_code":"DEVICE-SECRET","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":1}`
		case "/login/oauth/access_token":
			switch polls(pollN.Add(1)) {
			case "ok":
				return 200, `{"access_token":"gho_GITHUB_SECRET","token_type":"bearer"}`
			case "denied":
				return 200, `{"error":"access_denied"}`
			case "expired":
				return 200, `{"error":"expired_token"}`
			case "slow":
				return 200, `{"error":"slow_down"}`
			case "busy":
				return 429, `{}`
			}
			return 200, `{"error":"authorization_pending"}`
		case "/copilot_internal/v2/token":
			return 200, fmt.Sprintf(`{"token":"COPILOT_SECRET","expires_at":%d,"endpoints":{"api":"https://api.example"}}`, time.Now().Add(30*time.Minute).Unix())
		}
		return 404, `{}`
	})
	return r, &pollN
}

func (r *rig) control(path string, body any) (int, map[string]any) {
	r.t.Helper()
	raw, _ := json.Marshal(body)
	res, err := r.client.Post("http://minter/"+path+"/copilot-work", "application/json", bytes.NewReader(raw))
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	for _, secret := range []string{"DEVICE-SECRET", "GITHUB_SECRET", "COPILOT_SECRET"} {
		if strings.Contains(string(data), secret) {
			r.t.Fatalf("a control answer carried %s: %q", secret, data)
		}
	}
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	return res.StatusCode, doc
}

func TestDeviceLoginStartsPendsThenSignsIn(t *testing.T) {
	r, polled := deviceRig(t, func(n int64) string {
		if n <= 3 {
			return "pending"
		}
		return "ok"
	})
	status, start := r.control("login-start", struct{}{})
	if status != 200 || start["status"] != "started" || start["verification_uri"] != "https://github.com/login/device" || start["user_code"] != "ABCD-1234" {
		t.Fatalf("start: %d %v", status, start)
	}
	if exp, _ := start["expires_in"].(float64); exp < 590 || exp > 600 {
		t.Fatalf("expires_in %v", start["expires_in"])
	}
	handle, _ := start["handle"].(string)
	if len(handle) < 16 {
		t.Fatalf("handle %q", handle)
	}
	if status, _ := r.control("login-start", struct{}{}); status != 409 {
		t.Fatalf("a second start while one is pending: %d", status)
	}
	status, doc := r.control("login-complete", map[string]string{"handle": handle})
	if status != http.StatusAccepted || doc["status"] != "pending" {
		t.Fatalf("first complete: %d %v", status, doc)
	}
	if wait, _ := doc["next_poll_in"].(float64); polled.Load() != 0 || wait < 8 || wait > 10 {
		t.Fatalf("asked %d times before the first poll was due, next in %v s", polled.Load(), wait)
	}
	for i := 1; i <= 5 && status == http.StatusAccepted; i++ {
		r.skew(time.Duration(i) * 10 * time.Second)
		status, doc = r.control("login-complete", map[string]string{"handle": handle})
	}
	if status != 200 || doc["status"] != "signed-in" {
		t.Fatalf("complete: %d %v", status, doc)
	}
	if a := r.get("copilot-work"); a.status != 200 || a.Token != "COPILOT_SECRET" {
		t.Fatalf("after sign-in the credential serves: %d %q", a.status, a.raw)
	}
	if strings.Contains(r.logs.String(), "SECRET") {
		t.Fatalf("a secret reached the log: %q", r.logs.String())
	}
	if status, _ := r.control("login-complete", map[string]string{"handle": handle}); status != 400 {
		t.Fatalf("the handle must be one-use: %d", status)
	}
}

func TestDeviceLoginDeniedExpiredAndBadHandle(t *testing.T) {
	for _, tc := range []struct{ answer, want string }{{"denied", "invalid_login"}, {"expired", "login_expired"}} {
		r, _ := deviceRig(t, func(int64) string { return tc.answer })
		_, start := r.control("login-start", struct{}{})
		handle, _ := start["handle"].(string)
		if status, doc := r.control("login-complete", map[string]string{"handle": "not-the-handle-0123456789"}); status != 400 || doc["error"] != "invalid_handle" {
			t.Fatalf("%s: wrong handle: %d %v", tc.answer, status, doc)
		}
		r.skew(10 * time.Second)
		if status, doc := r.control("login-complete", map[string]string{"handle": handle}); status != 400 || doc["error"] != tc.want {
			t.Fatalf("%s: got %d %v, want 400 %s", tc.answer, status, doc, tc.want)
		}
		if status, _ := r.control("login-start", struct{}{}); status != 200 {
			t.Fatalf("%s: a new start after the failed one: %d", tc.answer, status)
		}
	}
}

func TestDeviceLoginRejectsACodeAndHonoursSlowDown(t *testing.T) {
	r, polls := deviceRig(t, func(n int64) string {
		if n == 1 {
			return "slow"
		}
		return "pending"
	})
	_, start := r.control("login-start", struct{}{})
	handle, _ := start["handle"].(string)
	if status, _ := r.control("login-complete", map[string]string{"handle": handle, "code": "x"}); status != 400 {
		t.Fatalf("a code on a device sign-in: %d", status)
	}
	for _, at := range []struct {
		second int
		polls  int64
	}{{9, 0}, {11, 1}, {24, 1}, {27, 2}} {
		r.skew(time.Duration(at.second) * time.Second)
		if status, _ := r.control("login-complete", map[string]string{"handle": handle}); status != http.StatusAccepted {
			t.Fatalf("at %d s: %d", at.second, status)
		}
		if n := polls.Load(); n != at.polls {
			t.Fatalf("at %d s: asked %d times, want %d", at.second, n, at.polls)
		}
	}
}

func TestADeviceSignInEndedByAWaitSaysWhenToTryAgain(t *testing.T) {
	r, polled := deviceRig(t, func(int64) string { return "busy" })
	_, start := r.control("login-start", struct{}{})
	handle, _ := start["handle"].(string)
	r.skew(10 * time.Second)
	status, doc := r.control("login-complete", map[string]string{"handle": handle})
	reason, _ := doc["reason"].(string)
	if status != http.StatusServiceUnavailable || doc["error"] != "endpoint_cooling" || !strings.Contains(reason, "next try at") {
		t.Fatalf("a sign-in the 429 outlives answered %d %v, want endpoint_cooling with the next try", status, doc)
	}
	if n := polled.Load(); n != 1 {
		t.Fatalf("asked %d times, want 1", n)
	}
}

func TestChatGPTRemoteLoginUnchangedForOtherKinds(t *testing.T) {
	r := newRig(t, seedTokens(3600))
	res, err := r.client.Post("http://minter/login-start/"+instName, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatalf("a refresh_token instance must still have no remote sign-in: %d", res.StatusCode)
	}
}
