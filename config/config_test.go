package config

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// write drops a hush.toml into dir and returns dir.
func write(t *testing.T, dir, content string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "hush.toml"), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// asHome makes dir the config dir under the user's home for one test.
func asHome(t *testing.T, dir string) {
	t.Helper()
	prev := homeConfigDir
	homeConfigDir = func() string { return dir }
	t.Cleanup(func() { homeConfigDir = prev })
}

func TestLoadDefaults(t *testing.T) {
	t.Setenv("HUSH_KEYRING_SERVICE", "")
	dir := t.TempDir()
	asHome(t, dir)
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TTL != 30*time.Minute {
		t.Errorf("ttl = %s, want 30m", cfg.TTL)
	}
	if want := filepath.Join(dir, "identity.age"); cfg.IdentityFile != want {
		t.Errorf("identity = %s, want %s", cfg.IdentityFile, want)
	}
	if cfg.Unlock.Method != "auto" {
		t.Errorf("unlock method = %q, want auto", cfg.Unlock.Method)
	}
	if cfg.Unlock.Keyring.Service != "hush" || cfg.Unlock.Keyring.Account != "default" {
		t.Errorf("keyring = %+v, want hush/default", cfg.Unlock.Keyring)
	}
}

// TestLoadFileOverlaysDefaults also pins the shape of the file: absent
// keys keep their defaults rather than zeroing.
func TestLoadFileOverlaysDefaults(t *testing.T) {
	t.Setenv("HUSH_KEYRING_SERVICE", "")
	dir := write(t, t.TempDir(), `
ttl = "168h"

[unlock]
method = "exec"
exec = ["pass", "show", "hush/passphrase"]
`)
	asHome(t, dir)
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TTL != 168*time.Hour {
		t.Errorf("ttl = %s, want 168h", cfg.TTL)
	}
	if cfg.Unlock.Method != "exec" {
		t.Errorf("method = %q", cfg.Unlock.Method)
	}
	if len(cfg.Unlock.Exec) != 3 || cfg.Unlock.Exec[0] != "pass" {
		t.Errorf("exec = %v", cfg.Unlock.Exec)
	}
	// Untouched by the file, so still the default.
	if cfg.Unlock.Keyring.Service != "hush" {
		t.Errorf("keyring service = %q, want the default to survive", cfg.Unlock.Keyring.Service)
	}
	if want := filepath.Join(dir, "identity.age"); cfg.IdentityFile != want {
		t.Errorf("identity = %s, want the default to survive", cfg.IdentityFile)
	}
}

func TestEnvBeatsFile(t *testing.T) {
	dir := write(t, t.TempDir(), "ttl = \"1h\"\nidentity = \"/from/file\"\n")
	t.Setenv("HUSH_TTL", "5m")
	t.Setenv("HUSH_IDENTITY", "/from/env")
	t.Setenv("HUSH_KEYRING_SERVICE", "figaro-dev")

	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.TTL != 5*time.Minute {
		t.Errorf("ttl = %s, want the env to win", cfg.TTL)
	}
	if cfg.IdentityFile != "/from/env" {
		t.Errorf("identity = %s, want the env to win", cfg.IdentityFile)
	}
	if cfg.Unlock.Keyring.Service != "figaro-dev" {
		t.Errorf("keyring service = %q, want the env to win", cfg.Unlock.Keyring.Service)
	}
}

func TestMissingFileIsNotAnError(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadFromDirs(dir, dir, dir); err != nil {
		t.Fatalf("a missing hush.toml must be fine: %v", err)
	}
}

func TestBadInputIsAnError(t *testing.T) {
	t.Run("unparseable ttl", func(t *testing.T) {
		dir := write(t, t.TempDir(), `ttl = "half past four"`)
		if _, err := loadFromDirs(dir, dir, dir); err == nil {
			t.Fatal("want an error")
		}
	})
	t.Run("malformed toml", func(t *testing.T) {
		dir := write(t, t.TempDir(), "ttl = \nunclosed [")
		if _, err := loadFromDirs(dir, dir, dir); err == nil {
			t.Fatal("want an error")
		}
	})
}

// TestLoadsAreIndependent is the bug the viper removal fixed: package-level
// state meant a second Load with different dirs inherited the first one's
// search path and defaults. Two loads must see only their own directory.
func TestLoadsAreIndependent(t *testing.T) {
	first := write(t, t.TempDir(), "ttl = \"1h\"\n")
	second := t.TempDir() // no hush.toml at all

	if _, err := loadFromDirs(first, first, first); err != nil {
		t.Fatalf("first load: %v", err)
	}
	cfg, err := loadFromDirs(second, second, second)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if cfg.TTL != 30*time.Minute {
		t.Errorf("ttl = %s — the first load's config leaked into the second", cfg.TTL)
	}
	if want := filepath.Join(second, "identity.age"); cfg.IdentityFile != want {
		t.Errorf("identity = %s, want %s — the first load's default leaked", cfg.IdentityFile, want)
	}
}

// TestLoadFileUnlockMethod pins the "file" method's key, which is a
// bare string rather than exec's argv array.
func TestLoadFileUnlockMethod(t *testing.T) {
	dir := write(t, t.TempDir(), `
[unlock]
method = "file"
file = "/home/someone/.config/hush/passphrase"
`)
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Unlock.Method != "file" {
		t.Errorf("method = %q", cfg.Unlock.Method)
	}
	if want := "/home/someone/.config/hush/passphrase"; cfg.Unlock.File != want {
		t.Errorf("file = %q, want %q", cfg.Unlock.File, want)
	}
}

// 12-06: a test pointed HUSH_CONFIG_DIR at a temp dir with no hush.toml,
// resolved the service "hush", and deleted the owner's entry. A config
// dir other than the home one must not name the home entry by default.
func TestARelocatedConfigDirGetsItsOwnKeyringService(t *testing.T) {
	t.Setenv("HUSH_KEYRING_SERVICE", "")
	home, elsewhere := t.TempDir(), t.TempDir()
	asHome(t, home)

	cfg, err := loadFromDirs(elsewhere, elsewhere, elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	svc := cfg.Unlock.Keyring.Service
	if !regexp.MustCompile(`^hush@[0-9a-f]{8}$`).MatchString(svc) {
		t.Fatalf("relocated service = %q, want hush@<8 hex>", svc)
	}
	if cfg.Unlock.Keyring.Named {
		t.Fatal("a defaulted service reports itself as named")
	}

	again, _ := loadFromDirs(elsewhere, elsewhere, elsewhere)
	if again.Unlock.Keyring.Service != svc {
		t.Fatalf("the same dir resolved %q then %q", svc, again.Unlock.Keyring.Service)
	}
	other := t.TempDir()
	third, _ := loadFromDirs(other, other, other)
	if third.Unlock.Keyring.Service == svc {
		t.Fatalf("two relocated dirs share %q", svc)
	}

	atHome, _ := loadFromDirs(home, home, home)
	if atHome.Unlock.Keyring.Service != "hush" {
		t.Fatalf("home config dir service = %q, want hush", atHome.Unlock.Keyring.Service)
	}
}

func TestAnUnknownHomeCountsAsRelocated(t *testing.T) {
	t.Setenv("HUSH_KEYRING_SERVICE", "")
	asHome(t, "")
	dir := t.TempDir()
	cfg, _ := loadFromDirs(dir, dir, dir)
	if cfg.Unlock.Keyring.Service == "hush" {
		t.Fatal("with no known home, a config dir resolved the home service")
	}
}

func TestANamedServiceIsKeptWherever(t *testing.T) {
	asHome(t, t.TempDir())

	t.Setenv("HUSH_KEYRING_SERVICE", "")
	dir := write(t, t.TempDir(), "[unlock.keyring]\nservice = \"hush\"\n")
	cfg, _ := loadFromDirs(dir, dir, dir)
	if cfg.Unlock.Keyring.Service != "hush" || !cfg.Unlock.Keyring.Named {
		t.Fatalf("file-named service = %+v, want hush, named", cfg.Unlock.Keyring)
	}

	t.Setenv("HUSH_KEYRING_SERVICE", "hush-dev-shell")
	bare := t.TempDir()
	cfg, _ = loadFromDirs(bare, bare, bare)
	if cfg.Unlock.Keyring.Service != "hush-dev-shell" || !cfg.Unlock.Keyring.Named {
		t.Fatalf("env-named service = %+v, want hush-dev-shell, named", cfg.Unlock.Keyring)
	}
}

func TestMaxTTLFromFileAndEnv(t *testing.T) {
	t.Setenv("HUSH_MAX_TTL", "")
	dir := write(t, t.TempDir(), "ttl = \"30m\"\nmax_ttl = \"24h\"\n")
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxTTL != 24*time.Hour {
		t.Errorf("max_ttl = %s, want 24h from the file", cfg.MaxTTL)
	}
	t.Setenv("HUSH_MAX_TTL", "2h")
	if cfg, err = loadFromDirs(dir, dir, dir); err != nil || cfg.MaxTTL != 2*time.Hour {
		t.Errorf("max_ttl = %v, %v; want 2h from the env", cfg, err)
	}
}

func TestMaxTTLUnsetIsZeroSoTheTTLStaysAHardLifetime(t *testing.T) {
	t.Setenv("HUSH_MAX_TTL", "")
	dir := write(t, t.TempDir(), "ttl = \"30m\"\n")
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil || cfg.MaxTTL != 0 {
		t.Fatalf("max_ttl = %v, %v; want 0", cfg, err)
	}
	t.Setenv("HUSH_MAX_TTL", "soon")
	if _, err := loadFromDirs(dir, dir, dir); err == nil {
		t.Fatal("an unparseable max_ttl was accepted")
	}
}

func TestUnlockMethodAndCredentialFromEnv(t *testing.T) {
	dir := write(t, t.TempDir(), "[unlock]\nmethod = \"keyring\"\n")
	t.Setenv("HUSH_UNLOCK_METHOD", "credential")
	t.Setenv("HUSH_UNLOCK_CREDENTIAL", "hush.passphrase")
	cfg, err := loadFromDirs(dir, dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Unlock.Method != "credential" || cfg.Unlock.Credential != "hush.passphrase" {
		t.Fatalf("unlock = %+v; want the unit's env to beat the file", cfg.Unlock)
	}
}
