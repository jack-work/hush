package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Finding M1 at the socket: oauth_register and oauth_delete took "../x"
// and wrote or removed x.toml beside the oauth directory.
func TestOAuthOpsRefuseANameThatLeavesTheStore(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, "state")
	victim := filepath.Join(state, "escape.toml")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestAgent(t, filepath.Join(root, "run"), state)
	t.Cleanup(func() { _ = a.oauth.Stop() })
	ops := map[string]func(Request) []byte{
		"oauth_register": a.handleOAuthRegister,
		"oauth_get":      a.handleOAuthGet,
		"oauth_refresh":  a.handleOAuthRefresh,
		"oauth_delete":   a.handleOAuthDelete,
	}
	for op, handle := range ops {
		for _, name := range []string{"../escape", "../../escape", "a/b", ".", ".."} {
			reply := handle(Request{Op: op, OAuth: &OAuthRequest{
				Name: name, TokenURL: "https://token.invalid/token", ClientID: "client-fixture",
				AccessToken: "access-fixture", RefreshToken: "refresh-fixture", ExpiresIn: 60,
			}})
			var resp Response
			if err := json.Unmarshal(reply, &resp); err != nil {
				t.Fatalf("%s %q: %v", op, name, err)
			}
			if resp.OK || resp.ErrorCode != ErrCodeOAuthBadRequest {
				t.Errorf("%s %q answered ok=%v code=%q, want oauth_bad_request", op, name, resp.OK, resp.ErrorCode)
			}
			if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep" {
				t.Fatalf("%s %q destroyed %s", op, name, victim)
			}
		}
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == victim {
			return err
		}
		t.Errorf("a refused request wrote %s", p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
