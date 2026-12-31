//go:build linux

package cli

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/ca"
	"github.com/jack-work/hush/internal/agent"
	"github.com/jack-work/hush/svid"
	"github.com/jack-work/hush/workload"
)

const bundleRefresh = 5 * time.Minute

var caCmd = &cobra.Command{
	Use:   "ca",
	Short: "The troupe's certificate authority: root, node intermediates and keys",
	Long: `The root key is read on stdin and never from a file or argv; the troupe-root
hush command delivers it. Everything else is a file path, so systemd can hand
the keys in with LoadCredential=.`,
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
}

var caKeygenCmd = &cobra.Command{
	Use:   "keygen <out-file>",
	Short: "Write a new private key (0600) and print its public key",
	Args:  cobra.ExactArgs(1),
	RunE:  runCAKeygen,
}

var caRootCmd = &cobra.Command{
	Use:   "root <trust-domain>",
	Short: "Print the root certificate for the root key on stdin",
	Args:  cobra.ExactArgs(1),
	RunE:  runCARoot,
}

var caIntermediateCmd = &cobra.Command{
	Use:   "intermediate <trust-domain> <node>",
	Short: "Sign a node's intermediate with the root key on stdin",
	Args:  cobra.ExactArgs(2),
	RunE:  runCAIntermediate,
}

var caCSRCmd = &cobra.Command{
	Use:   "csr <trust-domain> <node>",
	Short: "Print the request with which another CA signs a node's intermediate",
	Long: `The request asks for everything the certificate must carry; a CA that sets the
fields itself finds them on stderr. docs/existing-ca.md has the way for openssl,
step and Vault. The CA has to know that this machine is that node: the name in
the certificate is the node hush will speak for.`,
	Args: cobra.ExactArgs(2),
	RunE: runCACSR,
}

var caCheckCmd = &cobra.Command{
	Use:   "check <trust-domain> <node>",
	Short: "Say whether a node's intermediate and what stands above it will do, and what is missing",
	Args:  cobra.ExactArgs(2),
	RunE:  runCACheck,
}

var workloadCmd = &cobra.Command{
	Use:               "workload",
	Short:             "The workload socket: SVIDs for attested local processes",
	PersistentPreRunE: func(*cobra.Command, []string) error { return nil },
}

var workloadServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Issue X.509 and JWT SVIDs to the processes that connect",
	Args:  cobra.NoArgs,
	RunE:  runWorkloadServe,
}

var workloadJWTCmd = &cobra.Command{
	Use:   "jwt <audience>...",
	Short: "Print a JWT-SVID for this process",
	Args:  cobra.MinimumNArgs(1),
	RunE:  runWorkloadJWT,
}

var workloadX509Cmd = &cobra.Command{
	Use:   "x509 <out-dir>",
	Short: "Write this process's X.509-SVID, key and bundle to a directory",
	Args:  cobra.ExactArgs(1),
	RunE:  runWorkloadX509,
}

var workloadBundleCmd = &cobra.Command{
	Use:   "bundle",
	Short: "Print the trust bundle: the roots and this node's public JWT key, for a program that verifies elsewhere",
	Args:  cobra.NoArgs,
	RunE:  runWorkloadBundle,
}

func init() {
	caKeygenCmd.Flags().Bool("jwt", false, "an ECDSA P-256 key for JWT-SVIDs instead of Ed25519")
	caKeygenCmd.Flags().String("alg", "ed25519", "ed25519, p256 or p384, for a CA that signs no Ed25519 keys")
	caKeygenCmd.MarkFlagsMutuallyExclusive("jwt", "alg")
	caCSRCmd.Flags().String("key", "", "the node's private key, PEM, from ca keygen (required)")
	caCheckCmd.Flags().String("root-cert", "", "the root certificates, PEM, one or more (required)")
	caCheckCmd.Flags().String("intermediate-cert", "", "the node's intermediate, PEM, then the CAs between it and the root (required)")
	caCheckCmd.Flags().String("intermediate-key", "", "its private key PEM: also issue a throwaway certificate and verify it")
	caIntermediateCmd.Flags().String("public-key", "", "the node's public key, PEM (required)")
	caIntermediateCmd.Flags().Duration("ttl", ca.IntermediateTTL, "lifetime")
	caCmd.AddCommand(caKeygenCmd, caRootCmd, caIntermediateCmd, caCSRCmd, caCheckCmd)
	rootCmd.AddCommand(caCmd)

	f := workloadServeCmd.Flags()
	f.String("trust-domain", "", "the troupe (required)")
	f.String("node", "", "this node's name (required)")
	f.String("root-cert", "", "root certificate PEM, one or more (required)")
	f.String("intermediate-cert", "", "this node's intermediate PEM, then any CAs between it and the root (required)")
	f.String("intermediate-key", "", "its private key PEM, e.g. under $CREDENTIALS_DIRECTORY (required)")
	f.String("jwt-key", "", "ECDSA P-256 key PEM for JWT-SVIDs (none: JWT-SVIDs are refused)")
	f.String("socket", "", "bind this path when not socket-activated")
	f.String("policy", "node", "node: unit and uid identities; node+machines: also sandbox identities from --machines")
	f.String("machines", "", "the sandbox map JSON for --policy node+machines (template, base, size, machines)")
	for _, c := range []*cobra.Command{workloadJWTCmd, workloadX509Cmd, workloadBundleCmd} {
		c.Flags().String("trust-domain", "", "the troupe (required)")
		c.Flags().String("socket", "", "the workload socket (default $"+workload.SocketEnv+", /run/hush/workload.sock, $XDG_RUNTIME_DIR/hush/workload.sock)")
	}
	workloadCmd.AddCommand(workloadServeCmd, workloadJWTCmd, workloadX509Cmd, workloadBundleCmd)
	rootCmd.AddCommand(workloadCmd)
}

func runCAKeygen(cmd *cobra.Command, args []string) error {
	jwt, _ := cmd.Flags().GetBool("jwt")
	var key crypto.Signer
	var err error
	alg, _ := cmd.Flags().GetString("alg")
	switch {
	case jwt || alg == "p256":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case alg == "p384":
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case alg == "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	default:
		return fmt.Errorf("--alg %q: want ed25519, p256 or p384", alg)
	}
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	return pem.Encode(cmd.OutOrStdout(), &pem.Block{Type: "PUBLIC KEY", Bytes: pub})
}

func rootFromStdin(cmd *cobra.Command) (ed25519.PrivateKey, error) {
	raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 64<<10))
	if err != nil {
		return nil, err
	}
	return ca.ParseRoot(raw)
}

func runCARoot(cmd *cobra.Command, args []string) error {
	key, err := rootFromStdin(cmd)
	if err != nil {
		return err
	}
	c, err := ca.RootCert(args[0], key)
	if err != nil {
		return err
	}
	return pem.Encode(cmd.OutOrStdout(), &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func runCAIntermediate(cmd *cobra.Command, args []string) error {
	pubPath, _ := cmd.Flags().GetString("public-key")
	ttl, _ := cmd.Flags().GetDuration("ttl")
	if pubPath == "" {
		return errors.New("--public-key is required")
	}
	pub, err := readPublicKey(pubPath)
	if err != nil {
		return err
	}
	key, err := rootFromStdin(cmd)
	if err != nil {
		return err
	}
	rc, err := ca.RootCert(args[0], key)
	if err != nil {
		return err
	}
	c, err := ca.IssueIntermediate(key, rc, args[0], args[1], pub, time.Now(), ttl)
	if err != nil {
		return err
	}
	return pem.Encode(cmd.OutOrStdout(), &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func readPEM(path, want string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != want {
		return nil, fmt.Errorf("%s: want a PEM %s", path, want)
	}
	return block.Bytes, nil
}

func readPublicKey(path string) (crypto.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

func readCerts(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for block, rest := pem.Decode(raw); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%s: want PEM CERTIFICATE blocks alone, got %s", path, block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: certificate %d: %w", path, len(out)+1, err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: want a PEM CERTIFICATE", path)
	}
	return out, nil
}

func readKey(path string) (crypto.Signer, error) {
	der, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", path)
	}
	return s, nil
}

func required(cmd *cobra.Command, names ...string) (map[string]string, error) {
	out := map[string]string{}
	for _, n := range names {
		v, _ := cmd.Flags().GetString(n)
		if v == "" {
			return nil, fmt.Errorf("--%s is required", n)
		}
		out[n] = v
	}
	return out, nil
}

func loadIntermediate(td, node, rootPath, certPath, keyPath string, now time.Time) (workload.Authority, error) {
	roots, err := readCerts(rootPath)
	if err != nil {
		return workload.Authority{}, err
	}
	chain, err := readCerts(certPath)
	if err != nil {
		return workload.Authority{}, err
	}
	key, err := readKey(keyPath)
	if err != nil {
		return workload.Authority{}, err
	}
	if pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(chain[0].PublicKey) {
		return workload.Authority{}, errors.New("the intermediate key does not match its certificate")
	}
	a := workload.Authority{Bundle: &bundle.Bundle{TrustDomain: td, Sequence: uint64(now.UnixMilli()), RefreshHint: bundleRefresh, X509Authorities: roots, JWTAuthorities: map[string]crypto.PublicKey{}}}
	path, err := ca.CheckNodeChain(td, node, chain, roots, now)
	if err != nil {
		return a, err
	}
	a.Intermediate, a.IntermediateCert, a.Above, a.Until = key, chain[0], chain[1:], ca.PathEnd(path)
	return a, tryAuthority(a, td, node, now)
}

func tryAuthority(a workload.Authority, td, node string, now time.Time) error {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	leaf, err := ca.IssueNode(a.Intermediate, a.IntermediateCert, td, node, pub, now, 0)
	if err != nil {
		return err
	}
	if _, err := svid.VerifyX509(append([]*x509.Certificate{leaf, a.IntermediateCert}, a.Above...), a.Bundle, now); err != nil {
		return fmt.Errorf("what this intermediate signs does not verify: %w", err)
	}
	return nil
}

func serveFlags(cmd *cobra.Command) (map[string]string, error) {
	return required(cmd, "trust-domain", "node", "root-cert", "intermediate-cert", "intermediate-key")
}

func loadAuthority(cmd *cobra.Command) (workload.Authority, string, string, error) {
	v, err := serveFlags(cmd)
	if err != nil {
		return workload.Authority{}, "", "", err
	}
	a, err := loadIntermediate(v["trust-domain"], v["node"], v["root-cert"], v["intermediate-cert"], v["intermediate-key"], time.Now())
	if errors.Is(err, ca.ErrIssuerExpired) {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("no X.509-SVIDs until a new intermediate is loaded", "reason", err.Error())
	} else if err != nil {
		return workload.Authority{}, "", "", err
	}
	if p, _ := cmd.Flags().GetString("jwt-key"); p != "" {
		k, err := readKey(p)
		if err != nil {
			return workload.Authority{}, "", "", err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok || ek.Curve != elliptic.P256() {
			return workload.Authority{}, "", "", fmt.Errorf("%s: want an ECDSA P-256 key", p)
		}
		kid, err := ca.JWTKeyID(v["node"], &ek.PublicKey)
		if err != nil {
			return workload.Authority{}, "", "", err
		}
		a.JWTKey, a.JWTKeyID = ek, kid
		a.Bundle.JWTAuthorities[kid] = &ek.PublicKey
	}
	return a, v["trust-domain"], v["node"], nil
}

func reloadAuthority(cmd *cobra.Command, old workload.Authority) (workload.Authority, error) {
	v, err := serveFlags(cmd)
	if err != nil {
		return old, err
	}
	a, err := loadIntermediate(v["trust-domain"], v["node"], v["root-cert"], v["intermediate-cert"], v["intermediate-key"], time.Now())
	if err != nil {
		return old, err
	}
	a.JWTKey, a.JWTKeyID = old.JWTKey, old.JWTKeyID
	a.Bundle.JWTAuthorities = old.Bundle.JWTAuthorities
	a.Bundle.Sequence = max(a.Bundle.Sequence, old.Bundle.Sequence+1)
	return a, nil
}

func reloadOnHangup(ctx context.Context, cmd *cobra.Command, srv *workload.Server, auth workload.Authority, hangup <-chan os.Signal) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hangup:
		}
		next, err := reloadAuthority(cmd, auth)
		if err != nil {
			srv.Log.Error("reload refused, the intermediate and roots stay as they were", "reason", err.Error())
			continue
		}
		auth = next
		srv.SetAuthority(auth)
		srv.Log.Info("reloaded", "intermediate_expires", auth.Until, "roots", len(auth.Bundle.X509Authorities), "bundle_sequence", auth.Bundle.Sequence)
	}
}

func runCACSR(cmd *cobra.Command, args []string) error {
	v, err := required(cmd, "key")
	if err != nil {
		return err
	}
	key, err := readKey(v["key"])
	if err != nil {
		return err
	}
	csr, err := ca.NodeRequest(args[0], args[1], key)
	if err != nil {
		return err
	}
	fmt.Fprintf(cmd.ErrOrStderr(), `The certificate must carry:
  subject           serialNumber=%s, once (the common name is free)
  basicConstraints  critical, CA:TRUE, pathlen:0
  keyUsage          critical, keyCertSign, cRLSign
  nameConstraints   critical, permitted;URI:%s, and no other URI
  extendedKeyUsage  none, or serverAuth and clientAuth
Each CA above it needs a path length that leaves room for it.
`, args[1], args[0])
	return pem.Encode(cmd.OutOrStdout(), &pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
}

func runCACheck(cmd *cobra.Command, args []string) error {
	v, err := required(cmd, "root-cert", "intermediate-cert")
	if err != nil {
		return err
	}
	roots, err := readCerts(v["root-cert"])
	if err != nil {
		return err
	}
	chain, err := readCerts(v["intermediate-cert"])
	if err != nil {
		return err
	}
	path, err := ca.CheckNodeChain(args[0], args[1], chain, roots, time.Now())
	if err != nil {
		return err
	}
	if key, _ := cmd.Flags().GetString("intermediate-key"); key != "" {
		if _, err := loadIntermediate(args[0], args[1], v["root-cert"], v["intermediate-cert"], key, time.Now()); err != nil {
			return err
		}
	}
	for _, c := range path {
		fmt.Fprintf(cmd.OutOrStdout(), "%s until %s\n", c.Subject, c.NotAfter.Format(time.RFC3339))
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "good for node %s of %s until %s\n", args[1], args[0], ca.PathEnd(path).Format(time.RFC3339))
	return err
}

func runWorkloadServe(cmd *cobra.Command, _ []string) error {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	auth, td, node, err := loadAuthority(cmd)
	if err != nil {
		return err
	}
	ln, err := agent.InheritedListener()
	if err != nil {
		return err
	}
	if ln == nil {
		path, _ := cmd.Flags().GetString("socket")
		if path == "" {
			return errors.New("not socket-activated and no --socket given")
		}
		_ = os.Remove(path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if ln, err = net.Listen("unix", path); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o666); err != nil {
			return err
		}
	}
	policy, err := servePolicy(cmd, td, node)
	if err != nil {
		return err
	}
	srv := workload.NewServer(workload.PeerAttestor, policy, auth)
	srv.Log = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	srv.Log.Info("workload socket serving", "trust_domain", td, "node", node, "intermediate_expires", auth.Until)
	go reloadOnHangup(ctx, cmd, srv, auth, hangup)
	return srv.Serve(ctx, ln)
}

// servePolicy builds the policy --policy names; node+machines needs --machines, and node refuses one.
func servePolicy(cmd *cobra.Command, td, node string) (workload.Policy, error) {
	name, _ := cmd.Flags().GetString("policy")
	path, _ := cmd.Flags().GetString("machines")
	switch name {
	case "node":
		if path != "" {
			return nil, errors.New("--machines needs --policy node+machines")
		}
		return workload.NodePolicy(td, node), nil
	case "node+machines":
		if path == "" {
			return nil, errors.New("--policy node+machines needs --machines")
		}
		s, err := workload.LoadSandboxes(path)
		if err != nil {
			return nil, err
		}
		return workload.MachinePolicy(td, node, s), nil
	}
	return nil, fmt.Errorf("--policy %q: want node or node+machines", name)
}

func workloadClient(cmd *cobra.Command) (*workload.Client, error) {
	v, err := required(cmd, "trust-domain")
	if err != nil {
		return nil, err
	}
	sock, _ := cmd.Flags().GetString("socket")
	if sock == "" {
		sock = workload.SocketPath()
	}
	return workload.NewClient(v["trust-domain"], sock), nil
}

func runWorkloadJWT(cmd *cobra.Command, args []string) error {
	c, err := workloadClient(cmd)
	if err != nil {
		return err
	}
	j, err := c.JWT(cmd.Context(), args...)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), j.Token)
	return err
}

func runWorkloadBundle(cmd *cobra.Command, _ []string) error {
	c, err := workloadClient(cmd)
	if err != nil {
		return err
	}
	b, err := c.Bundle(cmd.Context())
	if err != nil {
		return err
	}
	raw, err := b.Marshal()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
	return err
}

func runWorkloadX509(cmd *cobra.Command, args []string) error {
	c, err := workloadClient(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	b, err := c.Bundle(ctx)
	if err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	s, err := c.X509(ctx, key, b)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(args[0], 0o700); err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	var chain []byte
	for _, cert := range s.Chain {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	rawBundle, err := b.Marshal()
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{
		"svid.key":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"svid.pem":    chain,
		"bundle.json": rawBundle,
	} {
		if err := os.WriteFile(filepath.Join(args[0], name), data, 0o600); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s until %s (renew after %s)\n", s.ID, s.Chain[0].NotAfter.Format(time.RFC3339), s.RenewAfter.Format(time.RFC3339))
	return err
}
