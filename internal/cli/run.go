package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jack-work/hush/client"
	"github.com/jack-work/hush/internal/daemon"
	"github.com/jack-work/hush/internal/identity"
	"github.com/jack-work/hush/internal/singleton"
	"github.com/jack-work/hush/internal/unlock"
)

func runCmd(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return cmd.Help()
	}

	name := args[0]
	extra := args[1:]

	cmdDir := filepath.Join(cfg.CommandsDir, name)
	if _, err := os.Stat(cmdDir); err != nil {
		return fmt.Errorf("command %q not found (looked in %s)", name, cmdDir)
	}

	// Locate the command script, trying each platform candidate in order.
	spec, err := LoadSpec(cmdDir)
	if err != nil {
		return err
	}

	var scriptName string
	var cmdBytes []byte
	if !spec.Scriptless() {
		for _, name := range commandScriptNames() {
			p := filepath.Join(cmdDir, name)
			if b, err := os.ReadFile(p); err == nil {
				scriptName, cmdBytes = name, b
				break
			}
		}
	}
	if cmdBytes == nil && !spec.Scriptless() {
		// Check if this is a config-only command (secrets.toml but no script).
		secretsFile := filepath.Join(cmdDir, "secrets.toml")
		if _, secErr := os.Stat(secretsFile); secErr == nil {
			return fmt.Errorf("hey — %q is config-only, pal. no command script in there.\n\n"+
				"this one's meant to be read by another program through the hush client library.\n"+
				"it holds secrets, sure, but it don't run nothin'. that's someone else's job.\n\n"+
				"if you meant to make it runnable, drop a %s in:\n  %s", name, commandScriptNames()[0], cmdDir)
		}
		return fmt.Errorf("command %q missing a script (looked for %v in %s)",
			name, commandScriptNames(), cmdDir)
	}

	// Decrypt secrets if secrets.toml exists.
	values := make(map[string]string)
	secretsFile := filepath.Join(cmdDir, "secrets.toml")
	if _, err := os.Stat(secretsFile); err == nil {
		var decErr error
		values, decErr = decryptViaAgent(secretsFile)
		if decErr != nil {
			return decErr
		}
	}

	// OAuth credentials are resolved lazily, so a command that declares
	// none never wakes the agent for them.
	oauthResolver := func(credential string) (string, error) {
		sockPath := filepath.Join(cfg.RuntimeDir, "agent.sock")
		// Start the agent if it is not up, exactly as the secrets path does.
		// Without this, any command whose credentials are entirely OAuth
		// fails the moment the agent's TTL lapses — which for a long-running
		// unit means dying on a timer.
		if err := ensureAgent(context.Background(), sockPath); err != nil {
			return "", err
		}
		return client.NewWithSocket(sockPath).OAuthGet(credential)
	}

	child, cleanup, err := buildChild(spec, name, scriptName, string(cmdBytes), values, extra, oauthResolver)
	defer cleanup()
	if err != nil {
		return err
	}

	child.Stdin = os.Stdin
	child.Stdout = os.Stdout
	child.Stderr = os.Stderr

	if err := runBrokered(child, spec.Timeout.Duration); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		return err
	}
	return nil
}

// decryptViaAgent reads the secrets TOML file and sends it to the agent for
// decryption. If no agent is running, it starts one implicitly.
func decryptViaAgent(secretsFile string) (map[string]string, error) {
	data, err := os.ReadFile(secretsFile)
	if err != nil {
		return nil, fmt.Errorf("read secrets: %w", err)
	}

	var rawValues map[string]string
	if err := toml.Unmarshal(data, &rawValues); err != nil {
		return nil, fmt.Errorf("parse secrets toml: %w", err)
	}

	sockPath := filepath.Join(cfg.RuntimeDir, "agent.sock")

	// Ensure agent is running.
	if err := ensureAgent(context.Background(), sockPath); err != nil {
		return nil, err
	}

	c := client.NewWithSocket(sockPath)
	return c.Decrypt(rawValues)
}

// ensureAgent checks if an agent is running and, if not, starts one
// implicitly. With unlock.method = auto or keyring and a seeded OS
// keyring, this is silent and needs no terminal: the "just works"
// autostart path. Only the passphrase (TTY) backend needs an interactive
// terminal; when it needs one and none exists, the unlock returns a clear
// error, which we augment with recovery guidance.
func ensureAgent(ctx context.Context, sockPath string) error {
	if err := pingAgent(sockPath); err == nil {
		return nil // agent is alive
	}

	// No agent — clean up stale socket if present.
	os.Remove(sockPath)

	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	if interactive {
		fmt.Fprintln(os.Stderr, "No running agent. Starting one...")
	}

	id, err := promptAndUnlock(ctx, cfg.IdentityFile)
	if err != nil {
		if hint := unlockHint(err); hint != "" {
			return fmt.Errorf("%w\n\n%s", err, hint)
		}
		if !interactive {
			return fmt.Errorf("hush agent is not running and could not start it non-interactively: %w\n\n"+
				"Seed the passphrase into your OS keyring so autostart is silent:\n\n  hush keyring set\n\n"+
				"or start the agent manually from an interactive shell:\n\n  hush up -d", err)
		}
		return err
	}

	ttl := cfg.TTL
	if err := spawnDaemonWithID(id, ttl); err != nil {
		return err
	}

	return nil
}

// spawnDaemonWithID is the same as spawnDaemon but takes an explicit TTL
// and doesn't rely on flag state.
func spawnDaemonWithID(id *identity.DecryptedIdentity, ttl time.Duration) error {
	defer id.Zero()

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("find executable: %w", err)
	}

	if _, err := daemon.Spawn(exe, []string{"up", "--ttl", ttl.String()}, nil, id, agentPlacement()); err != nil {
		return err
	}

	if err := waitForAgent(cfg.RuntimeDir, 10*time.Second); err != nil {
		return fmt.Errorf("agent started but not responding: %w", err)
	}

	pid, _ := singleton.Holder(filepath.Join(cfg.RuntimeDir, "agent.pid"))
	fmt.Fprintf(os.Stderr, "Agent started (pid %d, ttl %s)\n", pid, ttl)
	daemon.CleanAgentLogs(time.Hour)
	return nil
}

// unlockHint answers the one failure whose stock advice was actively
// misleading: a passphrase that does not match the identity. The old text
// offered `hush keyring set`, which seeds the keyring with the same wrong
// passphrase and fails identically, and it never named the source the
// passphrase actually came from. Empty means "no special guidance".
func unlockHint(err error) string {
	if errors.Is(err, unlock.ErrIdentityUnreadable) {
		return fmt.Sprintf("hush looked for the identity at %s (config dir %s).\nCreate one with `hush init`, or point HUSH_CONFIG_DIR at the right place.",
			cfg.IdentityFile, cfg.ConfigDir)
	}
	if errors.Is(err, unlock.ErrSavedPassphraseRejected) {
		return fmt.Sprintf("The keyring entry (service %q, account %q) was left as it is.\nReplace it with `hush keyring set`, or run any hush command from a terminal and type the right passphrase.",
			cfg.Unlock.Keyring.Service, cfg.Unlock.Keyring.Account)
	}
	if !strings.Contains(err.Error(), "incorrect passphrase") {
		return ""
	}
	var source string
	switch cfg.Unlock.Method {
	case "file":
		source = fmt.Sprintf("The passphrase came from %s. Rewrite it (mode 0600) with\nthe one you gave `hush init`.", cfg.Unlock.File)
	case "keyring":
		source = fmt.Sprintf("The passphrase came from the OS keyring (service %q, account %q).\nReseed it with `hush keyring set`.",
			cfg.Unlock.Keyring.Service, cfg.Unlock.Keyring.Account)
	case "exec":
		source = fmt.Sprintf("The passphrase came from %s.", strings.Join(cfg.Unlock.Exec, " "))
	case "credential":
		source = fmt.Sprintf("The passphrase came from the systemd credential %q. Seal it again with the\none you gave `hush init`, then restart the unit.", cfg.Unlock.Credential)
	default:
		source = "The passphrase you typed does not match this identity."
	}
	return source + "\n\nIf it is lost for good, start over with `hush reset`: it deletes the\nidentity AND every secret sealed to it, which cannot be undone."
}
