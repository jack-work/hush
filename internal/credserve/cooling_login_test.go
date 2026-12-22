//go:build linux

package credserve

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/jack-work/hush/internal/oauth"
)

type refusing429 struct{}

func (refusing429) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"1933"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

func closeEndpoint(t *testing.T, stateDir, endpoint string) *oauth.Cooldowns {
	t.Helper()
	c := oauth.OpenCooldowns(stateDir, log.New(io.Discard, "", 0))
	_, err := c.Ask(endpoint, &http.Client{Transport: refusing429{}}, func(client *http.Client) (oauth.Tokens, error) {
		resp, err := client.Get(endpoint)
		if err == nil {
			resp.Body.Close()
		}
		return oauth.Tokens{}, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNoSignInStartsWhileItsTokenEndpointIsClosed(t *testing.T) {
	remote := func(r *rig, start func() (int, map[string]any)) func(*testing.T, string) {
		return func(t *testing.T, endpoint string) {
			c := closeEndpoint(t, r.stateDir, endpoint)
			before := r.ep.posts.Load()
			status, doc := start()
			reason, _ := doc["reason"].(string)
			if status != http.StatusServiceUnavailable || doc["error"] != "endpoint_cooling" || !strings.Contains(reason, "next try at") {
				t.Fatalf("start while closed: %d %v", status, doc)
			}
			if n := r.ep.posts.Load(); n != before {
				t.Fatalf("%d requests went out", n-before)
			}
			if n, err := c.Clear(endpoint); n != 1 || err != nil {
				t.Fatalf("cleared %d: %v", n, err)
			}
			if status, doc := start(); status != http.StatusOK || doc["status"] != "started" {
				t.Fatalf("start after the wait was ended: %d %v", status, doc)
			}
		}
	}
	terminal := func(r *rig, l *Login, out interface{ String() string }) func(*testing.T, string) {
		return func(t *testing.T, endpoint string) {
			closeEndpoint(t, l.StateDir, endpoint)
			before := r.ep.posts.Load()
			l.ReadCode = func(string) (string, error) { t.Error("asked for a code"); return "", errors.New("asked") }
			var cooling *oauth.CoolingError
			if err := l.Run(context.Background()); !errors.As(err, &cooling) {
				t.Fatalf("err = %v, want the endpoint's wait", err)
			}
			if n := r.ep.posts.Load(); n != before || strings.Contains(out.String(), "https://") {
				t.Fatalf("%d requests went out, printed %q", n-before, out.String())
			}
		}
	}

	t.Run("minter, pasted code", func(t *testing.T) {
		r, _ := anthropicRig(t, oauth.Tokens{AccessToken: "A", RefreshToken: "R", ExpiresIn: 3600})
		r.srv.MinRefreshInterval = 0
		remote(r, func() (int, map[string]any) {
			status, doc, _ := controlPost{t, r}.do("login-start", map[string]any{})
			return status, doc
		})(t, oauth.AnthropicTokenURL)
	})
	t.Run("minter, device code", func(t *testing.T) {
		r, _ := deviceRig(t, func(int64) string { return "pending" })
		remote(r, func() (int, map[string]any) { return r.control("login-start", struct{}{}) })(t, r.cfg.Instances["copilot-work"].GitHubTokenURL)
	})
	t.Run("minter, device code, Copilot exchange closed", func(t *testing.T) {
		r, _ := deviceRig(t, func(int64) string { return "pending" })
		remote(r, func() (int, map[string]any) { return r.control("login-start", struct{}{}) })(t, r.cfg.Instances["copilot-work"].TokenURL)
	})
	t.Run("terminal, Copilot exchange closed", func(t *testing.T) {
		r, l, out := loginRig(t)
		base := r.ep.srv.URL
		r.cfg.Instances["copilot-work"] = Instance{
			Kind:           KindCopilot,
			DeviceURL:      base + "/login/device/code",
			GitHubTokenURL: base + "/login/oauth/access_token",
			TokenURL:       base + "/copilot_internal/v2/token",
			ClientID:       "Iv1.x",
		}
		l.Name = "copilot-work"
		r.ep.setAnswer(func(int64, *http.Request) (int, string) { return 404, `{}` })
		terminal(r, l, out)(t, r.cfg.Instances["copilot-work"].TokenURL)
	})
	t.Run("terminal, pasted code", func(t *testing.T) {
		r, l, out := loginRig(t)
		terminal(r, l, out)(t, l.Config.Instances[l.Name].TokenURL)
	})
	t.Run("terminal, pinned provider", func(t *testing.T) {
		r, l, out := loginRig(t)
		l.Config.Instances[maxName] = (Instance{Kind: oauth.GrantAnthropic}).pinnedDefaults()
		l.Name = maxName
		terminal(r, l, out)(t, oauth.AnthropicTokenURL)
	})
}
