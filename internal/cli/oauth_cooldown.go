package cli

import (
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/jack-work/hush/internal/oauth"
)

func init() {
	oauthCmd.AddCommand(cooldownCmd(func(*cobra.Command) (string, []string, error) {
		return cfg.StateDir, oauth.StoredEndpoints(cfg.StateDir), nil
	}))
}

func openCooldowns(stateDir string) *oauth.Cooldowns {
	return oauth.OpenCooldowns(stateDir, log.New(os.Stderr, "", 0))
}

func cooldownCmd(where func(*cobra.Command) (stateDir string, endpoints []string, err error)) *cobra.Command {
	list := &cobra.Command{
		Use:   "cooldown",
		Short: "List the token endpoints hush is waiting for",
		Long: `When a token endpoint answers 429, hush sends it nothing until the time it
named, for every credential that uses it. This lists those endpoints and the
time each wait ends.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			stateDir, endpoints, err := where(cmd)
			if err != nil {
				return err
			}
			closures, err := openCooldowns(stateDir).List(endpoints)
			if err != nil {
				return err
			}
			printClosures(cmd.OutOrStdout(), closures, time.Now())
			return nil
		},
	}
	clear := &cobra.Command{
		Use:   "clear <endpoint>",
		Short: "End the wait for one token endpoint, or for all with --all",
		Long: `End a wait before its time, for example after the server was restarted. A
running agent sees it at the next request somebody makes. A background
refresh that is already asleep keeps to the old time.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			all, _ := cmd.Flags().GetBool("all")
			if all == (len(args) == 1) {
				return fmt.Errorf("name one endpoint, or pass --all")
			}
			stateDir, _, err := where(cmd)
			if err != nil {
				return err
			}
			which := ""
			if !all {
				which = args[0]
			}
			n, err := openCooldowns(stateDir).Clear(which)
			if err != nil {
				return err
			}
			if n == 0 && !all {
				return fmt.Errorf("hush is not waiting for %s", which)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "ended %d wait(s)\n", n)
			return nil
		},
	}
	clear.Flags().Bool("all", false, "end every wait")
	list.AddCommand(clear)
	return list
}

func printClosures(w io.Writer, closures []oauth.Closure, now time.Time) {
	if len(closures) == 0 {
		fmt.Fprintln(w, "no token endpoint is being waited for")
		return
	}
	for _, c := range closures {
		left := "over; the next request tries it"
		if wait := c.Until.Sub(now); wait > 0 {
			left = wait.Round(time.Second).String() + " left"
		}
		fmt.Fprintf(w, "%s  until %s (%s)\n", c.Endpoint, c.Until.Format(time.RFC3339), left)
	}
}
