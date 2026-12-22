package cli

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/oauth"
)

type refusing429 struct{}

func (refusing429) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"1933"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

func TestOAuthLoginStopsBeforeTheBrowserWhileTheEndpointIsClosed(t *testing.T) {
	const endpoint = "https://auth.example/api/oidc/token"
	old := cfg
	nowhere := t.TempDir() + "/none"
	cfg = &config.Config{StateDir: t.TempDir(), RuntimeDir: t.TempDir(), IdentityFile: nowhere, Unlock: config.UnlockConfig{Method: "file", File: nowhere}}
	t.Cleanup(func() { cfg = old })
	c := oauth.OpenCooldowns(cfg.StateDir, log.New(io.Discard, "", 0))
	if _, err := c.Ask(endpoint, &http.Client{Transport: refusing429{}}, func(client *http.Client) (oauth.Tokens, error) {
		resp, err := client.Get(endpoint)
		if err == nil {
			resp.Body.Close()
		}
		return oauth.Tokens{}, err
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HUSH_RUNTIME_DIR", cfg.RuntimeDir)
	for flag, value := range map[string]string{
		"authorize-url": "https://auth.example/authorize", "token-url": endpoint,
		"redirect-uri": "http://localhost/cb", "client-id": "client", "scopes": "openid",
	} {
		was := oauthLoginCmd.Flags().Lookup(flag).Value.String()
		if err := oauthLoginCmd.Flags().Set(flag, value); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = oauthLoginCmd.Flags().Set(flag, was) })
	}
	var cooling *oauth.CoolingError
	if err := runOAuthLogin(oauthLoginCmd, []string{"prov"}); !errors.As(err, &cooling) {
		t.Fatalf("err = %v, want the endpoint's wait before anything else", err)
	}
}
