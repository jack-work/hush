//go:build linux

package credserve

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jack-work/hush/internal/oauth"
)

func TestAPastedSignInLastsAsLongAsItsStartSays(t *testing.T) {
	raw, err := os.ReadFile("testdata/pasted_login.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name   string `json:"name"`
		After  int    `json:"after"`
		Status int    `json:"status"`
		Error  string `json:"error"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			r, _ := anthropicRig(t, oauth.Tokens{AccessToken: "A", RefreshToken: "R", ExpiresIn: 3600})
			r.srv.MinRefreshInterval = 0
			r.ep.setAnswer(func(int64, *http.Request) (int, string) {
				return 200, `{"access_token":"A2","refresh_token":"R2","expires_in":28800}`
			})
			now := time.Now()
			r.srv.Now = func() time.Time { return now }
			post := controlPost{t, r}
			_, started, _ := post.do("login-start", map[string]any{})
			if started["expires_in"] != float64(300) {
				t.Fatalf("start says it lasts %v s, want 300", started["expires_in"])
			}
			authorize, err := url.Parse(started["authorize_url"].(string))
			if err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Duration(row.After) * time.Second)
			status, done, _ := post.do("login-complete", map[string]any{"handle": started["handle"], "code": "good-code#" + authorize.Query().Get("state")})
			if got, _ := done["error"].(string); status != row.Status || got != row.Error {
				t.Fatalf("%d %q, want %d %q", status, got, row.Status, row.Error)
			}
		})
	}
}
