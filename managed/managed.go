// Package managed provides a high-level interface for applications that embed
// hush as a dependency. It supports two modes transparently:
//
//   - External: if the hush CLI is installed and/or the default hush agent is
//     already running, delegate to it. The application shares the user's
//     existing hush identity and agent.
//
//   - Embedded: if hush is not installed, the application manages its own
//     identity and agent in a dedicated config directory. The consuming
//     binary re-execs itself to spawn the agent daemon.
//
// Usage from a consuming application's main():
//
//	func main() {
//	    // Check if we're a re-exec'd agent child — if so, run the agent and exit.
//	    if managed.IsAgentChild() {
//	        if err := managed.RunAgentChild(); err != nil {
//	            log.Fatal(err)
//	        }
//	        return
//	    }
//
//	    // Normal application code.
//	    h, err := managed.New(managed.Options{
//	        AppName: "coolapp",
//	    })
//	    if err != nil { log.Fatal(err) }
//
//	    vals, err := h.Decrypt(map[string]string{"token": "AGE-ENC[...]"})
//	    ...
//	}
package managed

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/jack-work/hush/client"
	"github.com/jack-work/hush/config"
	"github.com/jack-work/hush/internal/agent"
	"github.com/jack-work/hush/internal/daemon"
	"github.com/jack-work/hush/internal/identity"
	"github.com/jack-work/hush/internal/oskeyring"
	"github.com/jack-work/hush/internal/peercred"
	"github.com/jack-work/hush/internal/unlock"
)

// Options configures a managed hush instance.
type Options struct {
	// AppName is used to namespace the embedded config directory
	// (e.g. ~/.config/<AppName>/hush/). Required.
	AppName string

	// Mode selects the backend. Zero value (ModeUnspecified) means
	// "managed picks the default", which is currently ModeEmbedded —
	// the consuming binary re-execs itself as the agent. Set
	// ModeExternal explicitly to opt into using a system-installed
	// `hush` daemon (shared across consumers).
	//
	// We default to embedded because it's the friction-free install
	// story: `go install <consumer>` and it works, no separate hush
	// install, no "my keys disappeared when I installed hush later"
	// surprise from auto-detection pivoting modes underfoot.
	Mode Mode

	// Dirs overrides the default directory resolution. If set, these take
	// precedence over both external hush defaults and the AppName-derived
	// paths. Useful for testing or non-standard layouts.
	Dirs *config.Dirs

	// TTL for the embedded agent. Defaults to the value in the resolved
	// hush config (typically 30m).
	TTL time.Duration

	// AgentArgs are extra arguments passed to the re-exec'd child when
	// spawning an embedded agent. The consuming application can use these
	// to route into its agent subcommand if desired.
	AgentArgs []string

	// AgentEnv are extra environment variables (KEY=VALUE) passed to the
	// re-exec'd child. SpawnEnvVar is always set automatically.
	AgentEnv []string

	// Logger for the embedded agent. If nil, logs to stderr.
	Logger *log.Logger

	// PromptPassphrase, when non-nil, replaces hush's built-in TTY
	// prompt during first-run identity bootstrap. The callback should
	// drive the entire passphrase UX (prompt, confirm, validate) and
	// return the agreed-upon bytes. The caller owns the returned
	// buffer; hush will wipe it after use.
	//
	// Use this to integrate hush's bootstrap into a richer TUI — e.g.,
	// a bubbletea/huh-driven form that owns the terminal and would
	// otherwise collide with hush trying to read from /dev/tty in
	// parallel.
	//
	// Returning a nil/empty slice or an error aborts the bootstrap;
	// the consumer must handle the error from EnsureReady.
	PromptPassphrase func() ([]byte, error)
}

// Hush is a managed hush client that transparently handles external vs
// embedded mode.
type Hush struct {
	cfg    *config.Config
	client *client.Client
	opts   Options
	mode   Mode
}

// Mode describes which hush backend is in use.
type Mode int

const (
	// ModeUnspecified is the zero value; treated as ModeEmbedded in New.
	ModeUnspecified Mode = iota
	// ModeEmbedded means this application is managing its own hush agent
	// by re-execing itself. This is the default — zero install friction,
	// per-consumer identity, no surprises.
	ModeEmbedded
	// ModeExternal means an existing system-installed hush agent is being
	// used. Opt-in for power users who want to share secrets across
	// consumers.
	ModeExternal
)

func (m Mode) String() string {
	switch m {
	case ModeUnspecified:
		return "unspecified"
	case ModeExternal:
		return "external"
	case ModeEmbedded:
		return "embedded"
	default:
		return "unknown"
	}
}

// childConfigEnv is used to pass the config directory path to the re-exec'd
// agent child so it loads the correct config.
const childConfigEnv = "HUSH_MANAGED_CONFIG_DIR"
const childStateEnv = "HUSH_MANAGED_STATE_DIR"
const childRuntimeEnv = "HUSH_MANAGED_RUNTIME_DIR"

var ErrKeyringUnresponsive = oskeyring.ErrUnresponsive

// IsAgentChild reports whether the current process was re-exec'd by managed
// to serve as an embedded hush agent. Call this early in main().
func IsAgentChild() bool {
	return os.Getenv(agent.SpawnEnvVar) == "1"
}

// RunAgentChild runs the embedded agent. Call this from main() when
// IsAgentChild() returns true. It blocks until the agent exits.
func RunAgentChild() error {
	// Resolve config from env vars set by the parent.
	dirs := config.Dirs{
		ConfigDir:  os.Getenv(childConfigEnv),
		StateDir:   os.Getenv(childStateEnv),
		RuntimeDir: os.Getenv(childRuntimeEnv),
	}

	cfg, err := config.LoadWithDirs(dirs)
	if err != nil {
		return fmt.Errorf("managed agent: load config: %w", err)
	}

	logger := log.New(os.Stderr, "hush: ", log.LstdFlags)

	// Try to set up a log file in the state dir.
	if err := os.MkdirAll(cfg.StateDir, 0700); err == nil {
		logPath := filepath.Join(cfg.StateDir, "hush.log")
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
			logger = log.New(f, "hush: ", log.LstdFlags)
			defer f.Close()
		}
	}

	return agent.RunChildFromPipe(cfg.TTL, cfg.MaxTTL, cfg.RuntimeDir, cfg.StateDir, logger)
}

// New creates a managed hush instance. Behavior depends on Options.Mode:
//
//   - ModeUnspecified (default) or ModeEmbedded: prepares to manage an
//     embedded agent (the consumer's own binary, re-exec'd). The agent
//     isn't started until EnsureReady or a Decrypt call.
//   - ModeExternal: requires a system-installed hush agent or `hush`
//     binary on PATH. Returns an error if neither is found — explicit,
//     so the consumer learns at startup rather than at first secret
//     fetch.
//
// New does NOT prompt for a passphrase. Call EnsureReady() to trigger
// that lazily.
func New(opts Options) (*Hush, error) {
	if opts.AppName == "" {
		return nil, fmt.Errorf("managed.Options.AppName is required")
	}

	h := &Hush{opts: opts}

	mode := opts.Mode
	if mode == ModeUnspecified {
		mode = ModeEmbedded
	}

	switch mode {
	case ModeExternal:
		if h.tryExternal() {
			return h, nil
		}
		if _, err := exec.LookPath("hush"); err == nil {
			if h.tryExternalCLI() {
				return h, nil
			}
		}
		return nil, fmt.Errorf("managed: Options.Mode = External but no live hush agent or `hush` binary found on PATH")

	case ModeEmbedded:
		if err := h.setupEmbedded(); err != nil {
			return nil, err
		}
		return h, nil

	default:
		return nil, fmt.Errorf("managed: unknown Mode %v", mode)
	}
}

// Mode returns whether this instance is using external or embedded hush.
func (h *Hush) Mode() Mode {
	return h.mode
}

// Config returns the resolved hush config.
func (h *Hush) Config() *config.Config {
	return h.cfg
}

// Decrypt sends values to the agent for decryption. Starts the agent if
// needed (may prompt for passphrase on stderr/stdin).
func (h *Hush) Decrypt(values map[string]string) (map[string]string, error) {
	if err := h.ensureAgent(); err != nil {
		return nil, err
	}
	return h.client.Decrypt(values)
}

// Encrypt sends values to the agent for encryption. Starts the agent if
// needed (may prompt for passphrase on stderr/stdin).
func (h *Hush) Encrypt(values map[string]string) (map[string]string, error) {
	if err := h.ensureAgent(); err != nil {
		return nil, err
	}
	return h.client.Encrypt(values)
}

// Client returns the underlying hush client for direct socket operations.
// The agent may not be running yet; call EnsureReady() first if needed.
func (h *Hush) Client() *client.Client {
	return h.client
}

// EnsureReady makes sure the agent is running, starting it if necessary.
// In embedded mode with no identity, returns an error describing what
// the user needs to do.
func (h *Hush) EnsureReady() error {
	return h.ensureAgent()
}

// Init generates a new hush identity in the managed config directory.
// Only meaningful in embedded mode. Returns the public key string.
//
// The passphrase buffer is the caller's; this method does not wipe it.
// Callers that want to discard the passphrase immediately should
// `defer wipe(passphrase)`.
func (h *Hush) Init(passphrase []byte) (publicKey string, err error) {
	if h.mode == ModeExternal {
		return "", fmt.Errorf("init not supported in external mode — use 'hush init' directly")
	}
	return initIdentity(h.cfg, passphrase)
}

// KeyringTarget returns the resolved (service, account) pair the unlock
// backends read and write. Consumers managing the entry must ask rather
// than re-derive: embedded mode scopes the service to AppName.
func (h *Hush) KeyringTarget() (service, account string) {
	if h.cfg == nil {
		return "", ""
	}
	return h.cfg.Unlock.Keyring.Service, h.cfg.Unlock.Keyring.Account
}

// IdentityFile returns the path to the encrypted age identity.
func (h *Hush) IdentityFile() string {
	if h.cfg == nil {
		return ""
	}
	return h.cfg.IdentityFile
}

// PublicKey returns the age recipient written beside the identity.
func (h *Hush) PublicKey() (string, error) {
	b, err := os.ReadFile(h.IdentityFile() + ".pub")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// HasIdentity reports whether an identity file exists at the configured path.
func (h *Hush) HasIdentity() bool {
	_, err := os.Stat(h.cfg.IdentityFile)
	return err == nil
}

// --- internal ---

func (h *Hush) tryExternal() bool {
	// Check if the default hush agent socket is responsive.
	sockPath, err := client.DefaultSocket()
	if err != nil {
		return false
	}

	c := client.NewWithSocket(sockPath)
	if c.Ping() != nil {
		return false
	}

	// External agent is alive — use it.
	cfg, err := config.Load()
	if err != nil {
		return false
	}

	h.cfg = cfg
	h.client = c
	h.mode = ModeExternal
	return true
}

func (h *Hush) tryExternalCLI() bool {
	// hush is on PATH but agent isn't running. We won't start it here —
	// that requires a passphrase. We just note that external mode is
	// available and will try `hush up -d` when ensureAgent is called.
	cfg, err := config.Load()
	if err != nil {
		return false
	}

	// Only use external CLI if the user actually has an identity set up.
	if _, err := os.Stat(cfg.IdentityFile); err != nil {
		return false
	}

	sockPath := filepath.Join(cfg.RuntimeDir, "agent.sock")
	h.cfg = cfg
	h.client = client.NewWithSocket(sockPath)
	h.mode = ModeExternal
	return true
}

func (h *Hush) setupEmbedded() error {
	dirs := h.opts.Dirs
	if dirs == nil {
		d, err := config.AppDirs(h.opts.AppName)
		if err != nil {
			return fmt.Errorf("resolve dirs: %w", err)
		}
		dirs = &d
	}

	cfg, err := config.LoadWithDirs(*dirs)
	if err != nil {
		return fmt.Errorf("managed: load config: %w", err)
	}

	if h.opts.TTL > 0 {
		cfg.TTL = h.opts.TTL
	}

	// In embedded mode, each consumer has its own identity and its own
	// keyring entry. If the user hasn't named the keyring service,
	// scope it to the AppName so figaro's keyring entry doesn't trample
	// gws's (and vice versa). User-supplied non-default values win.
	if !cfg.Unlock.Keyring.Named || cfg.Unlock.Keyring.Service == "hush" {
		cfg.Unlock.Keyring.Service = h.opts.AppName
	}

	if err := config.CheckRuntimeDir(cfg.RuntimeDir); err != nil {
		return err
	}
	sockPath := filepath.Join(cfg.RuntimeDir, "agent.sock")
	h.cfg = cfg
	h.client = client.NewWithSocket(sockPath)
	h.mode = ModeEmbedded
	return nil
}

func (h *Hush) ensureAgent() error {
	if h.mode == ModeEmbedded {
		if err := config.CheckRuntimeDir(h.cfg.RuntimeDir); err != nil {
			return err
		}
	}
	// Already running?
	pingErr := h.client.Ping()
	if pingErr == nil {
		return nil
	}
	if errors.Is(pingErr, peercred.ErrForeign) || errors.Is(pingErr, peercred.ErrUnknown) {
		return pingErr
	}

	switch h.mode {
	case ModeExternal:
		return h.startExternal()
	case ModeEmbedded:
		return h.startEmbedded()
	default:
		return fmt.Errorf("unknown hush mode")
	}
}

func (h *Hush) startExternal() error {
	hushBin, err := exec.LookPath("hush")
	if err != nil {
		return fmt.Errorf("hush agent is not running and hush binary not found on PATH.\n\n" +
			"Either start hush manually (hush up -d) or install hush:\n  go install github.com/jack-work/hush@latest")
	}

	// Shell out to hush up -d. This will prompt for passphrase via the
	// terminal, which is the correct UX for external mode.
	cmd := exec.Command(hushBin, "up", "-d")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("failed to start hush agent: %w", err)
	}

	return nil
}

// VerifyPassphrase reports whether pp decrypts the on-disk identity,
// without retaining the key material. The buffer is left intact.
// EnsureGrant guarantees the RUNNING agent understands a grant, restarting
// it if it does not.
//
// A managed agent OUTLIVES THE BINARY THAT SPAWNED IT. In embedded mode the
// consumer re-execs itself to serve as the agent, and that process keeps
// running across upgrades of the consumer: so a freshly installed binary
// can be talking to an agent built from the previous release, which answers
// a request it has never heard of with a bad-request error. That is a
// puzzle for whoever reads it, and it is not the caller's bug.
//
// In embedded mode the agent is our own child, holds no state a restart
// loses (everything durable is on disk, encrypted), and comes back as the
// current binary — so a stale one is simply restarted. An EXTERNAL agent
// belongs to the user or to a service manager; killing it is not ours to
// do, so the error says what to run instead.
func (h *Hush) EnsureGrant(grant string) error {
	ok, err := h.Client().SupportsGrant(grant)
	if err != nil {
		return fmt.Errorf("hush: ask the agent what it supports: %w", err)
	}
	if ok {
		return nil
	}
	if h.Mode() != ModeEmbedded {
		return fmt.Errorf("the running hush agent does not support the %q grant; "+
			"it predates this build. Restart it and retry: hush down && hush up", grant)
	}
	if err := h.Client().Shutdown(); err != nil && !agentAlreadyGone(err) {
		return fmt.Errorf("hush: stop the stale agent: %w", err)
	}
	if err := h.EnsureReady(); err != nil {
		return fmt.Errorf("hush: restart the agent: %w", err)
	}
	ok, err = h.Client().SupportsGrant(grant)
	if err != nil {
		return fmt.Errorf("hush: re-ask the restarted agent: %w", err)
	}
	if !ok {
		return fmt.Errorf("the hush agent still does not support the %q grant after a restart", grant)
	}
	return nil
}

// agentAlreadyGone reports whether a shutdown failed because there was
// nothing left to shut down: someone else already restarted it, which is
// the outcome we wanted.
func agentAlreadyGone(err error) bool {
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

func (h *Hush) VerifyPassphrase(pp []byte) error {
	id, err := identity.Unlock(h.cfg.IdentityFile, pp)
	if err == nil {
		id.Zero()
	}
	return err
}

func (h *Hush) startEmbedded() error {
	var passphrase []byte
	var err error

	if !h.HasIdentity() {
		// First run: prompt twice, init identity, persist to keyring
		// where appropriate. Returns the (still-live) passphrase bytes
		// so we can use them directly to unlock the just-written
		// identity — no second prompt.
		passphrase, err = h.bootstrapNewIdentity()
		if err != nil {
			return err
		}
	} else {
		// Returning user: resolve via the configured unlock backend.
		// Verify gates keyring persistence on actual decryption, and
		// PromptPassphrase keeps the consumer in charge of any prompt.
		hooks := unlock.Hooks{Verify: h.VerifyPassphrase, IdentityFile: h.cfg.IdentityFile}
		if h.opts.PromptPassphrase != nil {
			hooks.Prompt = func(context.Context) ([]byte, error) {
				return h.opts.PromptPassphrase()
			}
		}
		u, uerr := unlock.New(h.cfg.Unlock, hooks)
		if uerr != nil {
			return uerr
		}
		passphrase, err = u.Passphrase(context.Background())
		if err != nil {
			return fmt.Errorf("unlock %s: %w", h.opts.AppName, err)
		}
	}

	id, err := identity.Unlock(h.cfg.IdentityFile, passphrase)
	for i := range passphrase {
		passphrase[i] = 0
	}
	if err != nil {
		return fmt.Errorf("unlock identity: %w", err)
	}

	// Re-exec ourselves as the agent daemon.
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find executable: %w", err)
	}

	env := append(h.opts.AgentEnv,
		childConfigEnv+"="+h.cfg.ConfigDir,
		childStateEnv+"="+h.cfg.StateDir,
		childRuntimeEnv+"="+h.cfg.RuntimeDir,
	)

	args := h.opts.AgentArgs
	if len(args) == 0 {
		// Default: no special args, the child detects via SpawnEnvVar.
		args = []string{}
	}

	pid, err := agent.SpawnDaemon(exe, args, env, id, daemon.Options{
		LogPath:  filepath.Join(h.cfg.StateDir, "agent.log"),
		Instance: h.cfg.RuntimeDir,
	})
	if err != nil {
		return err
	}

	if err := agent.WaitForAgent(h.cfg.RuntimeDir, 3*time.Second); err != nil {
		return fmt.Errorf("embedded agent started (pid %d) but not responding: %w", pid, err)
	}

	return nil
}

// bootstrapNewIdentity runs the first-run identity creation flow:
// prompts the user for a passphrase (twice, confirming match), writes
// the encrypted age identity to disk, and \u2014 when the configured
// unlock method is keyring-aware \u2014 persists the passphrase to the OS
// keyring so subsequent startups are silent.
//
// Returns the (still-live) passphrase bytes so the caller can use them
// to unlock the identity immediately without a second prompt. The
// caller owns the buffer and is responsible for wiping it.
func (h *Hush) bootstrapNewIdentity() ([]byte, error) {
	// If the consumer supplied a callback, delegate the entire
	// passphrase UX. The callback owns the terminal (e.g. a
	// bubbletea/huh form) and returns the agreed-upon bytes after
	// its own prompt+confirm+validation.
	if h.opts.PromptPassphrase != nil {
		pp, err := h.opts.PromptPassphrase()
		if err != nil {
			return nil, err
		}
		if len(pp) == 0 {
			return nil, fmt.Errorf("passphrase cannot be empty")
		}
		return h.finalizeBootstrap(pp)
	}

	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, fmt.Errorf(
			"first-time setup for %q needs a controlling terminal, but stdin is not a TTY. "+
				"Run your application interactively once to set the passphrase, "+
				"or pre-initialize via your application's setup command.",
			h.opts.AppName)
	}

	fmt.Fprintf(os.Stderr, "\n[hush] First-time setup for %q.\n", h.opts.AppName)
	fmt.Fprintln(os.Stderr, "[hush] Choose a passphrase to encrypt your secrets at rest.")
	fmt.Fprintln(os.Stderr, "[hush] You'll only be asked once \u2014 we'll save it to your OS keyring.")
	fmt.Fprintln(os.Stderr)

	pp1, err := promptOnce("Passphrase: ")
	if err != nil {
		return nil, err
	}
	if len(pp1) == 0 {
		return nil, fmt.Errorf("passphrase cannot be empty")
	}
	pp2, err := promptOnce("Confirm:    ")
	if err != nil {
		wipe(pp1)
		return nil, err
	}
	if !bytesEqual(pp1, pp2) {
		wipe(pp1)
		wipe(pp2)
		return nil, fmt.Errorf("passphrases do not match")
	}
	wipe(pp2)
	return h.finalizeBootstrap(pp1)
}

// finalizeBootstrap writes the encrypted identity and — when the
// configured unlock method is keyring-aware — persists the
// passphrase to the OS keyring so the next startup is silent.
// Returns the (still-live) passphrase bytes; caller wipes when done.
func (h *Hush) finalizeBootstrap(pp []byte) ([]byte, error) {
	pub, err := initIdentity(h.cfg, pp)
	if err != nil {
		wipe(pp)
		return nil, fmt.Errorf("init identity: %w", err)
	}
	fmt.Fprintf(os.Stderr, "[hush] \u2713 identity created (public key %s)\n", pub)

	method := h.cfg.Unlock.Method
	if method == "" || method == "auto" || method == "keyring" {
		svc := h.cfg.Unlock.Keyring.Service
		acct := h.cfg.Unlock.Keyring.Account
		if svc != "" && acct != "" {
			if err := oskeyring.Set(svc, acct, string(pp)); err == nil {
				fmt.Fprintf(os.Stderr, "[hush] \u2713 saved to OS keyring (service=%q account=%q) \u2014 next startup will be silent.\n", svc, acct)
			} else {
				fmt.Fprintf(os.Stderr, "[hush] note: couldn't save to keyring (%v); you'll be prompted again next startup.\n", err)
			}
		}
	}
	fmt.Fprintln(os.Stderr)
	return pp, nil
}

func promptOnce(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pp, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	return pp, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
