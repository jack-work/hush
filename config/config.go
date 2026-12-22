package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/BurntSushi/toml"
)

type Config struct {
	TTL          time.Duration
	MaxTTL       time.Duration
	IdentityFile string
	ConfigDir    string
	CommandsDir  string
	StateDir     string
	RuntimeDir   string
	Unlock       UnlockConfig
}

type UnlockConfig struct {
	Method string

	// Keyring is consulted when Method == "keyring".
	Keyring KeyringConfig

	// Exec is the argv consulted when Method == "exec". The command's
	// stdout is read; a single trailing newline is stripped.
	Exec []string

	// File is the path consulted when Method == "file". The file must
	// not be readable by group or other; a single trailing newline is
	// stripped from its contents.
	File string

	Credential string
}

// KeyringConfig identifies the OS-keyring entry holding the hush
// passphrase. Account defaults to "default". Service defaults to "hush"
// for the config dir under the user's home, and to "hush@<8 hex>" (a
// hash of the config dir) for any other, so a relocated hush cannot
// address the entry of the one in the home dir.
//
// HUSH_KEYRING_SERVICE overrides Service (used by dev shells to
// namespace per-shell keyring entries, mirroring how HUSH_CONFIG_DIR
// scopes the on-disk config). Named records whether hush.toml or the
// environment named the service.
type KeyringConfig struct {
	Service string
	Account string
	Named   bool
}

const homeKeyringService = "hush"

// defaultKeyringService is the service for a config dir that does not
// name one.
func defaultKeyringService(cfgDir string) string {
	if home := homeConfigDir(); home != "" && sameDir(home, cfgDir) {
		return homeKeyringService
	}
	abs, err := filepath.Abs(cfgDir)
	if err != nil {
		abs = cfgDir
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return homeKeyringService + "@" + hex.EncodeToString(sum[:4])
}

func sameDir(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// Directory resolution honors, in priority order:
//
//  1. HUSH_CONFIG_DIR / HUSH_STATE_DIR / HUSH_RUNTIME_DIR — explicit
//     hush-scoped overrides used as-is (no "/hush" suffix appended).
//     These exist so dev shells and embedded callers can pin every
//     singleton without colliding with the user's session-level
//     XDG_RUNTIME_DIR, which is normally always set.
//  2. XDG_CONFIG_HOME / XDG_STATE_HOME / XDG_RUNTIME_DIR — standard
//     XDG dirs; "/hush" is appended.
//  3. Hard-coded defaults under $HOME (or os.TempDir for runtime).
func configDir() (string, error) {
	if d := os.Getenv("HUSH_CONFIG_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "hush"), nil
	}
	return defaultConfigDir()
}

func StateDir() (string, error) { return stateDir() }

func stateDir() (string, error) {
	if d := os.Getenv("HUSH_STATE_DIR"); d != "" {
		return d, nil
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "hush"), nil
	}
	return defaultStateDir()
}

func ResolveRuntimeDir() (dir string, tempFallback bool) {
	if d := os.Getenv("HUSH_RUNTIME_DIR"); d != "" {
		return d, false
	}
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "hush"), false
	}
	return filepath.Join(os.TempDir(), tempRuntimeName("hush")), true
}

func runtimeDir() (string, error) {
	d, tempFallback := ResolveRuntimeDir()
	if tempFallback {
		if err := ensurePrivateRuntimeDir(d); err != nil {
			return "", err
		}
	}
	return d, nil
}

func requiresPrivateRuntimeDir(dir string) bool {
	return filepath.Dir(filepath.Clean(dir)) == filepath.Clean(os.TempDir())
}

func RequirePrivateRuntimeDir(dir string) error {
	if requiresPrivateRuntimeDir(dir) {
		return ensurePrivateRuntimeDir(dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create runtime dir: %w", err)
	}
	return nil
}

func CheckRuntimeDir(dir string) error {
	if !requiresPrivateRuntimeDir(dir) {
		return nil
	}
	if _, err := os.Lstat(dir); err != nil {
		return nil
	}
	return checkPrivateRuntimeDir(dir, os.Getuid())
}

// Dirs holds explicit directory overrides. Any non-empty field takes
// precedence over the XDG / env-based defaults. Used by the managed
// package to point at an app-specific config root.
type Dirs struct {
	ConfigDir  string
	StateDir   string
	RuntimeDir string
}

// LoadWithDirs loads configuration using the supplied directory overrides.
// Empty fields in dirs fall back to the normal XDG resolution.
func LoadWithDirs(dirs Dirs) (*Config, error) {
	cfgDir := dirs.ConfigDir
	sDir := dirs.StateDir
	rDir := dirs.RuntimeDir

	var err error
	if cfgDir == "" {
		if cfgDir, err = configDir(); err != nil {
			return nil, err
		}
	}
	if sDir == "" {
		if sDir, err = stateDir(); err != nil {
			return nil, err
		}
	}
	if rDir == "" {
		if rDir, err = runtimeDir(); err != nil {
			return nil, err
		}
	}

	return loadFromDirs(cfgDir, sDir, rDir)
}

// Load reads config with priority: env > file > defaults.
func Load() (*Config, error) {
	cfgDir, err := configDir()
	if err != nil {
		return nil, err
	}
	sDir, err := stateDir()
	if err != nil {
		return nil, err
	}
	rDir, err := runtimeDir()
	if err != nil {
		return nil, err
	}

	return loadFromDirs(cfgDir, sDir, rDir)
}

// fileConfig is hush.toml on disk. Every field is optional; what is
// absent keeps its default.
type fileConfig struct {
	TTL      string `toml:"ttl"`
	MaxTTL   string `toml:"max_ttl"`
	Identity string `toml:"identity"`
	Unlock   struct {
		Method     string   `toml:"method"`
		Exec       []string `toml:"exec"`
		File       string   `toml:"file"`
		Credential string   `toml:"credential"`
		Keyring    struct {
			Service string `toml:"service"`
			Account string `toml:"account"`
		} `toml:"keyring"`
	} `toml:"unlock"`
}

// loadFromDirs resolves configuration in one pass: defaults, overlaid by
// <cfgDir>/hush.toml if it exists, overlaid by the environment.
//
// This used to be viper. Viper's cost was not its API — twelve calls —
// but its company: a second TOML parser next to the one we already use,
// a YAML parser in a program that has never seen YAML, a virtual
// filesystem, a file watcher for a file we never watch. Half a megabyte
// of linked symbols and nine modules to read five keys.
//
// It was also global state, which is a poor fit for a package whose
// callers deliberately load several configurations in one process:
// viper.AddConfigPath appends, so an embedded consumer resolving its own
// dirs after hush's would search both and could read the wrong hush.toml,
// and defaults set for the first load leaked into the second.
func loadFromDirs(cfgDir, sDir, rDir string) (*Config, error) {
	var f fileConfig
	f.TTL = "30m"
	f.Identity = filepath.Join(cfgDir, "identity.age")
	f.Unlock.Method = "auto"
	f.Unlock.Keyring.Account = "default"

	data, err := os.ReadFile(filepath.Join(cfgDir, "hush.toml"))
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read config: %w", err)
	}
	named := false
	if err == nil {
		md, err := toml.Decode(string(data), &f)
		if err != nil {
			return nil, fmt.Errorf("parse config: %w", err)
		}
		named = md.IsDefined("unlock", "keyring", "service")
	}

	overrideFromEnv("HUSH_TTL", &f.TTL)
	overrideFromEnv("HUSH_MAX_TTL", &f.MaxTTL)
	overrideFromEnv("HUSH_IDENTITY", &f.Identity)
	overrideFromEnv("HUSH_KEYRING_SERVICE", &f.Unlock.Keyring.Service)
	if os.Getenv("HUSH_KEYRING_SERVICE") != "" {
		named = true
	}
	if !named || f.Unlock.Keyring.Service == "" {
		f.Unlock.Keyring.Service = defaultKeyringService(cfgDir)
	}
	overrideFromEnv("HUSH_UNLOCK_METHOD", &f.Unlock.Method)
	overrideFromEnv("HUSH_UNLOCK_CREDENTIAL", &f.Unlock.Credential)

	ttl, err := time.ParseDuration(f.TTL)
	if err != nil {
		return nil, fmt.Errorf("parse ttl: %w", err)
	}
	var maxTTL time.Duration
	if f.MaxTTL != "" {
		if maxTTL, err = time.ParseDuration(f.MaxTTL); err != nil {
			return nil, fmt.Errorf("parse max_ttl: %w", err)
		}
	}

	return &Config{
		TTL:          ttl,
		MaxTTL:       maxTTL,
		IdentityFile: f.Identity,
		ConfigDir:    cfgDir,
		CommandsDir:  filepath.Join(cfgDir, "commands"),
		StateDir:     sDir,
		RuntimeDir:   rDir,
		Unlock: UnlockConfig{
			Method:  f.Unlock.Method,
			Keyring: KeyringConfig{Service: f.Unlock.Keyring.Service, Account: f.Unlock.Keyring.Account, Named: named},
			Exec:    f.Unlock.Exec,
			File:    f.Unlock.File,

			Credential: f.Unlock.Credential,
		},
	}, nil
}

func overrideFromEnv(key string, dst *string) {
	if v := os.Getenv(key); v != "" {
		*dst = v
	}
}

// AppDirs returns platform-correct config and state directories for a
// consuming application's embedded hush instance. Uses the same OS
// conventions as hush itself (XDG on Unix, APPDATA/LOCALAPPDATA on
// Windows) but scoped under the given app name instead of "hush".
func AppDirs(appName string) (Dirs, error) {
	cfgBase, err := defaultConfigDir()
	if err != nil {
		return Dirs{}, err
	}
	stateBase, err := defaultStateDir()
	if err != nil {
		return Dirs{}, err
	}
	// Replace the trailing "hush" segment with "<appName>/hush".
	cfgBase = filepath.Join(filepath.Dir(cfgBase), appName, "hush")
	stateBase = filepath.Join(filepath.Dir(stateBase), appName, "hush")
	return Dirs{
		ConfigDir:  cfgBase,
		StateDir:   stateBase,
		RuntimeDir: filepath.Join(os.TempDir(), tempRuntimeName(appName+"-hush")),
	}, nil
}
