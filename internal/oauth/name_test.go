package oauth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The names below are the minimized FuzzRegisterName seeds of finding M1
// and their neighbours: each would join onto the store as a path that
// leaves the oauth directory, or as no file at all.
var escapingNames = []string{"../x", "../../x", "a/b", "/abs", `a\b`, "", ".", "..", "a\x00b"}

func storeWithVictims(t *testing.T) (*Manager, string, []string) {
	t.Helper()
	root := t.TempDir()
	state := filepath.Join(root, "a", "b", "state")
	if err := os.MkdirAll(filepath.Join(state, "oauth"), 0o700); err != nil {
		t.Fatal(err)
	}
	victims := []string{
		filepath.Join(root, "x.toml"),
		filepath.Join(root, "a", "x.toml"),
		filepath.Join(root, "a", "b", "x.toml"),
		filepath.Join(state, "x.toml"),
	}
	for _, v := range victims {
		if err := os.WriteFile(v, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return newTestManager(t, state, newTestKey(t)), root, victims
}

func assertStoreUntouched(t *testing.T, root string, victims []string, entry, name string) {
	t.Helper()
	for _, v := range victims {
		if raw, err := os.ReadFile(v); err != nil || string(raw) != "keep" {
			t.Fatalf("%s(%q) destroyed %s", entry, name, v)
		}
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		for _, v := range victims {
			if p == v {
				return nil
			}
		}
		t.Errorf("%s(%q) wrote %s", entry, name, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEveryEntryPointRefusesANameThatLeavesTheStore(t *testing.T) {
	entries := map[string]func(m *Manager, name string) error{
		"Register": func(m *Manager, name string) error {
			cfg := testCfg
			cfg.Name = name
			return m.Register(cfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 60})
		},
		"Adopt":  func(m *Manager, name string) error { return m.Adopt(name) },
		"Delete": func(m *Manager, name string) error { return m.Delete(name) },
		"Get": func(m *Manager, name string) error {
			_, err := m.Get(name)
			return err
		},
		"GetFull": func(m *Manager, name string) error {
			_, _, err := m.GetFull(name)
			return err
		},
		"Lease": func(m *Manager, name string) error {
			_, err := m.Lease(name)
			return err
		},
		"Refresh": func(m *Manager, name string) error {
			_, err := m.Refresh(name)
			return err
		},
		"RefreshFull": func(m *Manager, name string) error {
			_, _, err := m.RefreshFull(name)
			return err
		},
		"TryRefresh": func(m *Manager, name string) error {
			_, err := m.TryRefresh(name)
			return err
		},
		"BeginLogin": func(m *Manager, name string) error { return m.BeginLogin(name) },
		"CompleteLogin": func(m *Manager, name string) error {
			cfg := pinnedConfig(pinned(GrantAnthropic))
			cfg.Name = name
			return m.CompleteLogin(context.Background(), cfg, "code-fixture", "state-fixture", "verifier-fixture", 0)
		},
	}
	for entry, call := range entries {
		for _, name := range escapingNames {
			m, root, victims := storeWithVictims(t)
			if err := call(m, name); !errors.Is(err, ErrInvalidName) {
				t.Errorf("%s(%q) = %v, want ErrInvalidName", entry, name, err)
			}
			assertStoreUntouched(t, root, victims, entry, name)
		}
	}
}

func TestOnePathElementNamesStayInTheStore(t *testing.T) {
	for _, name := range []string{"prov", "x.toml", ".credential-1", "a..b", "..x"} {
		m, root, victims := storeWithVictims(t)
		cfg := testCfg
		cfg.Name = name
		if err := m.Register(cfg, Tokens{AccessToken: "A1", RefreshToken: "R1", ExpiresIn: 60}); err != nil {
			t.Fatalf("Register(%q): %v", name, err)
		}
		oauthDir := filepath.Join(root, "a", "b", "state", "oauth")
		if _, err := os.Stat(filepath.Join(oauthDir, name+".toml")); err != nil {
			t.Fatalf("Register(%q) did not write into the store: %v", name, err)
		}
		if err := m.Delete(name); err != nil {
			t.Fatalf("Delete(%q): %v", name, err)
		}
		assertStoreUntouched(t, root, victims, "Register then Delete", name)
	}
}
