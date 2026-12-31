//go:build linux

package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/jack-work/hush/internal/agent"
	"github.com/jack-work/hush/mtls"
	"github.com/jack-work/hush/spiffeid"
	"github.com/jack-work/hush/workload"
)

var workloadAcceptCmd = &cobra.Command{
	Use:   "accept",
	Short: "Take mutual TLS connections from the named peers and pass their bytes on to a local socket",
	Args:  cobra.NoArgs,
	RunE:  runWorkloadAccept,
}

var workloadDialCmd = &cobra.Command{
	Use:   "dial",
	Short: "Pass the bytes of a local socket on to a named peer over mutual TLS",
	Args:  cobra.NoArgs,
	RunE:  runWorkloadDial,
}

func init() {
	workloadAcceptCmd.Flags().StringArray("peer", nil, "a SPIFFE ID that may connect; repeatable (required)")
	workloadAcceptCmd.Flags().String("listen", "", "host:port to take TLS connections on (required)")
	workloadAcceptCmd.Flags().String("to", "", "unix socket path or host:port that gets the bytes (required)")
	workloadDialCmd.Flags().String("peer", "", "the SPIFFE ID the other end must have (required)")
	workloadDialCmd.Flags().String("to", "", "host:port of the other end (required)")
	workloadDialCmd.Flags().String("listen", "", "unix socket path or host:port to bind when not socket-activated")
	for _, c := range []*cobra.Command{workloadAcceptCmd, workloadDialCmd} {
		c.Flags().String("socket", "", "the workload socket (default as for jwt and x509)")
		workloadCmd.AddCommand(c)
	}
}

func runWorkloadAccept(cmd *cobra.Command, _ []string) error {
	v, err := required(cmd, "listen", "to")
	if err != nil {
		return err
	}
	names, _ := cmd.Flags().GetStringArray("peer")
	peers, err := peerIDs(names)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	l, err := mtls.Listen(ctx, v["listen"])
	if err != nil {
		return err
	}
	src := mtlsSource(cmd, peers[0].TrustDomain())
	go src.KeepRenewed(ctx)
	src.Log.Info("accepting", "listen", l.Addr().String(), "to", v["to"], "peers", names)
	return src.AcceptRelay(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, networkOf(v["to"]), v["to"])
	}, peers...).Serve(ctx, l)
}

func runWorkloadDial(cmd *cobra.Command, _ []string) error {
	v, err := required(cmd, "peer", "to")
	if err != nil {
		return err
	}
	peers, err := peerIDs([]string{v["peer"]})
	if err != nil {
		return err
	}
	l, err := localListener(cmd)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	src := mtlsSource(cmd, peers[0].TrustDomain())
	go src.KeepRenewed(ctx)
	src.Log.Info("dialing", "listen", l.Addr().String(), "to", v["to"], "peer", v["peer"])
	return src.DialRelay(v["to"], peers[0]).Serve(ctx, l)
}

func peerIDs(names []string) ([]spiffeid.ID, error) {
	if len(names) == 0 {
		return nil, errors.New("--peer is required")
	}
	var out []spiffeid.ID
	for _, n := range names {
		id, err := spiffeid.Parse(n)
		if err != nil {
			return nil, fmt.Errorf("--peer: %w", err)
		}
		if len(out) > 0 && id.TrustDomain() != out[0].TrustDomain() {
			return nil, fmt.Errorf("--peer %s: want the trust domain %s of the others", n, out[0].TrustDomain())
		}
		out = append(out, id)
	}
	return out, nil
}

func mtlsSource(cmd *cobra.Command, td string) *mtls.Source {
	sock, _ := cmd.Flags().GetString("socket")
	if sock == "" {
		sock = workload.SocketPath()
	}
	src := mtls.NewSource(workload.NewClient(td, sock))
	src.Log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	return src
}

func networkOf(address string) string {
	if strings.HasPrefix(address, "/") {
		return "unix"
	}
	return "tcp"
}

func localListener(cmd *cobra.Command) (net.Listener, error) {
	l, err := agent.InheritedListener()
	if err != nil || l != nil {
		return l, err
	}
	address, _ := cmd.Flags().GetString("listen")
	if address == "" {
		return nil, errors.New("not socket-activated and no --listen given")
	}
	if networkOf(address) == "tcp" {
		return net.Listen("tcp", address)
	}
	if err := os.MkdirAll(filepath.Dir(address), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(address)
	if l, err = net.Listen("unix", address); err != nil {
		return nil, err
	}
	return l, os.Chmod(address, 0o600)
}
