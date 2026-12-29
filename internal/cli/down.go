package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/jack-work/hush/client"
	"github.com/jack-work/hush/internal/agent"
	"github.com/jack-work/hush/internal/singleton"
)

func init() {
	rootCmd.AddCommand(downCmd)
}

var downCmd = &cobra.Command{
	Use:   "down",
	Short: "Stop the running hush agent",
	RunE:  runDown,
}

const unansweredWait, drainWait = 5 * time.Second, 45 * time.Second

// runDown decides liveness by probing the agent's single-instance lock
// rather than pid heuristics: the shared lock can be taken iff no agent
// holds the exclusive one. The PID file is never removed (it is the lock
// inode; see agent.acquireLock).
//
// Shutdown is a socket RPC, not a signal: Windows cannot SIGTERM a
// detached daemon, and the RPC path works identically on every OS. If
// the agent holds the lock but will not answer, we force-terminate the
// pid as a last resort.
func runDown(cmd *cobra.Command, args []string) error {
	pidPath := filepath.Join(cfg.RuntimeDir, "agent.pid")
	sockPath := filepath.Join(cfg.RuntimeDir, "agent.sock")

	if fi, err := os.Lstat(pidPath); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file, so it is not an agent's lock: nothing was stopped", pidPath)
	}

	if free, _ := singleton.Free(pidPath); free {
		// No agent holds the lock. The socket node is either stale
		// litter from a hard-killed predecessor — remove it — or a
		// socket unit's, armed and waiting to activate the next agent,
		// in which case removing it would break activation silently.
		if !agent.SocketIsListening(sockPath) {
			os.Remove(sockPath)
		}
		return fmt.Errorf("no agent running (lock at %s is free)", pidPath)
	}

	pid, perr := singleton.Holder(pidPath)

	spared := false
	wait := drainWait
	err := client.NewWithSocket(sockPath).Shutdown()
	if err != nil {
		wait = unansweredWait
	}
	if err != nil && perr == nil && pid > 0 {
		if proc, e := os.FindProcess(pid); e == nil {
			if spared = !singleton.HeldBy(pidPath, pid); !spared {
				proc.Kill()
			}
			proc.Release()
		}
	}

	// The agent releases the lock as the last step of its shutdown.
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if free, _ := singleton.Free(pidPath); free {
			fmt.Fprintf(os.Stderr, "agent (pid %d) stopped\n", pid)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}

	if spared {
		return fmt.Errorf("the agent did not answer, and hush could not confirm that pid %d holds the lock at %s: it was left alone. If it is the agent, stop pid %d yourself", pid, pidPath, pid)
	}
	return fmt.Errorf("agent (pid %d) did not stop within %s", pid, wait)
}
