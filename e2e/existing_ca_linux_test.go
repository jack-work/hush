//go:build linux

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jack-work/hush/workload"
)

type site struct {
	t   *testing.T
	dir string
}

// newSite skips without the CA's own tools; EXISTING_CA_TOOLS=1 (the flake check) makes a missing one a failure.
func newSite(t *testing.T, tools ...string) site {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("EXISTING_CA_TOOLS") != "" {
				t.Fatal(err)
			}
			t.Skip(err)
		}
	}
	dir, err := os.MkdirTemp("", "ca")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return site{t, dir}
}

func (s site) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = s.dir
	cmd.Env = hermeticEnv("HOME="+s.dir, "STEPPATH="+filepath.Join(s.dir, "step"), "HUSH_CONFIG_DIR="+filepath.Join(s.dir, "hush"), "XDG_RUNTIME_DIR="+s.dir)
	return cmd
}

func (s site) try(name string, args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	cmd := s.command(name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	return out.String(), errOut.String(), err
}

func (s site) run(name string, args ...string) string {
	s.t.Helper()
	out, errOut, err := s.try(name, args...)
	if err != nil {
		s.t.Fatalf("%s %s: %v\n%s%s", name, strings.Join(args, " "), err, out, errOut)
	}
	return out
}

func (s site) hush(args ...string) string { s.t.Helper(); return s.run(hushBin, args...) }

func (s site) path(name string) string { return filepath.Join(s.dir, name) }

func (s site) write(name, content string) {
	s.t.Helper()
	if err := os.WriteFile(s.path(name+".new"), []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Rename(s.path(name+".new"), s.path(name)); err != nil {
		s.t.Fatal(err)
	}
}

func (s site) read(names ...string) string {
	s.t.Helper()
	var all string
	for _, n := range names {
		raw, err := os.ReadFile(s.path(n))
		if err != nil {
			s.t.Fatal(err)
		}
		all += string(raw)
	}
	return all
}

var opensslKeys = map[string][]string{
	"rsa2048": {"-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"},
	"p256":    {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"},
	"p384":    {"-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"},
	"ed25519": {"-algorithm", "ED25519"},
}

func (s site) opensslCA(name, by, kind string) {
	s.t.Helper()
	s.run("openssl", append([]string{"genpkey", "-out", name + ".key"}, opensslKeys[kind]...)...)
	args := []string{"req", "-x509", "-new", "-key", name + ".key", "-subj", "/O=Site/CN=" + name, "-days", "3650", "-out", name + ".pem",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"}
	if by != "" {
		args = append(args, "-CA", by+".pem", "-CAkey", by+".key")
	}
	s.run("openssl", args...)
}

func (s site) request(name, node, alg string) {
	s.t.Helper()
	s.hush("ca", "keygen", "--alg", alg, name+".key")
	s.write(name+".csr", s.hush("ca", "csr", "example", node, "--key", name+".key"))
}

func (s site) opensslSign(name, by string) {
	s.t.Helper()
	s.run("openssl", "x509", "-req", "-in", name+".csr", "-CA", by+".pem", "-CAkey", by+".key", "-days", "365", "-copy_extensions", "copy", "-out", name+".pem")
}

func TestACAMadeWithOpenSSL(t *testing.T) {
	for kind := range opensslKeys {
		t.Run(kind, func(t *testing.T) {
			s := newSite(t, "openssl")
			s.opensslCA("root", "", kind)
			s.opensslCA("issuing", "root", kind)
			s.request("node", "alpha", "ed25519")
			s.opensslSign("node", "issuing")
			s.write("chain.pem", s.read("node.pem", "issuing.pem"))
			out := s.hush("ca", "check", "example", "alpha", "--root-cert", "root.pem", "--intermediate-cert", "chain.pem", "--intermediate-key", "node.key")
			if !strings.Contains(out, "good for node alpha of example") {
				t.Fatal(out)
			}
			s.serve("root.pem", "chain.pem", "node.key").mustIssue()
		})
	}
}

func TestOpenSSLCertificatesThatWillNotDo(t *testing.T) {
	s := newSite(t, "openssl")
	s.opensslCA("root", "", "p256")
	s.request("node", "alpha", "ed25519")
	s.request("beta", "beta", "ed25519")
	s.opensslSign("beta", "root")
	const ca, uri = "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n", "nameConstraints=critical,permitted;URI:example\n"
	signed := func(name, subject, ext string, more ...string) string {
		s.write(name+".ext", ext)
		args := []string{"x509", "-req", "-in", "node.csr", "-CA", "root.pem", "-CAkey", "root.key", "-extfile", name + ".ext", "-out", name + ".pem", "-set_subject", subject}
		if len(more) == 0 {
			more = []string{"-days", "30"}
		}
		s.run("openssl", append(args, more...)...)
		return name + ".pem"
	}
	for name, c := range map[string]struct{ cert, want string }{
		"no node":        {signed("anon", "/CN=alpha", ca+uri), "serialNumber attributes (want one, the node's name)"},
		"another node":   {"beta.pem", `node "beta"'s, not "alpha"'s`},
		"path length":    {signed("long", "/CN=x/serialNumber=alpha", strings.Replace(ca, "pathlen:0", "pathlen:3", 1)+uri), "path length is 3"},
		"no path length": {signed("open", "/CN=x/serialNumber=alpha", strings.Replace(ca, ",pathlen:0", "", 1)+uri), "has no path length"},
		"another domain": {signed("other", "/CN=x/serialNumber=alpha", ca+"nameConstraints=critical,permitted;URI:other\n"), `want nameConstraints permitted;URI:example`},
		"no domain":      {signed("free", "/CN=x/serialNumber=alpha", ca), `want nameConstraints permitted;URI:example`},
		"expired":        {signed("late", "/CN=x/serialNumber=alpha", ca+uri, "-not_before", "20200101000000Z", "-not_after", "20210101000000Z"), "expired"},
		"a leaf":         {signed("leaf", "/CN=x/serialNumber=alpha", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"), "it is not a CA"},
		"a key":          {"node.key", "want PEM CERTIFICATE blocks alone, got PRIVATE KEY"},
	} {
		_, errOut, err := s.try(hushBin, "ca", "check", "example", "alpha", "--root-cert", "root.pem", "--intermediate-cert", c.cert)
		if err == nil || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: %v %s, want %q", name, err, errOut, c.want)
		}
	}
	s.opensslSign("node", "root")
	_, errOut, err := s.try(hushBin, "ca", "check", "example", "alpha", "--root-cert", "leaf.pem", "--intermediate-cert", "node.pem")
	if err == nil || !strings.Contains(errOut, "is not a CA") {
		t.Errorf("a leaf as the root: %v %s", err, errOut)
	}
	_, errOut, err = s.try(hushBin, "ca", "check", "example", "alpha", "--root-cert", "root.pem", "--intermediate-cert", "node.pem", "--intermediate-key", "beta.key")
	if err == nil || !strings.Contains(errOut, "does not match its certificate") {
		t.Errorf("another key: %v %s", err, errOut)
	}
}

const stepCATemplate = `{"subject": {{ toJson .Subject }}, "keyUsage": ["certSign", "crlSign"], "basicConstraints": {"isCA": true, "maxPathLen": %d}}`

const stepNodeTemplate = `{
  "subject": {"commonName": {{ toJson .Subject.CommonName }}, "serialNumber": {{ toJson .Token.sub }}},
  "keyUsage": ["certSign", "crlSign"],
  "basicConstraints": {"isCA": true, "maxPathLen": 0},
  "nameConstraints": {"critical": true, "permittedURIDomains": ["example"]}
}`

func TestACAMadeWithStep(t *testing.T) {
	s := newSite(t, "step", "step-ca")
	s.write("pw", "made-up")
	s.run("step", "ca", "init", "--name", "Site", "--dns", "127.0.0.1", "--address", "127.0.0.1:18443", "--provisioner", "people", "--password-file", "pw", "--deployment-type", "standalone")
	s.request("node", "alpha", "p256")

	t.Run("its usual intermediate has no room for a node", func(t *testing.T) {
		s.run("step", "crypto", "change-pass", "step/secrets/intermediate_ca_key", "--no-password", "--insecure", "-f", "--password-file", "pw")
		s.write("under.pem", s.run("step", "certificate", "sign", "--profile", "csr", "node.csr", "step/certs/intermediate_ca.crt", "step/secrets/intermediate_ca_key"))
		s.write("under-chain.pem", s.read("under.pem", "step/certs/intermediate_ca.crt"))
		_, errOut, err := s.try(hushBin, "ca", "check", "example", "alpha", "--root-cert", "step/certs/root_ca.crt", "--intermediate-cert", "under-chain.pem")
		if err == nil || !strings.Contains(errOut, "path length 0 and 1 CA(s) below it") {
			t.Fatalf("%v %s", err, errOut)
		}
	})

	t.Run("its root signs with step alone", func(t *testing.T) {
		s.write("offline.pem", s.run("step", "certificate", "sign", "--profile", "csr", "--password-file", "pw", "--not-after", "8760h", "node.csr", "step/certs/root_ca.crt", "step/secrets/root_ca_key"))
		s.serve("step/certs/root_ca.crt", "offline.pem", "node.key").mustIssue()
	})

	t.Run("a step-ca with room for it signs over the network", func(t *testing.T) {
		s.write("root.tpl", strings.Replace(fmt.Sprintf(stepCATemplate, 2), `"keyUsage"`, `"issuer": {{ toJson .Subject }}, "keyUsage"`, 1))
		s.write("issuing.tpl", fmt.Sprintf(stepCATemplate, 1))
		s.write("node.tpl", stepNodeTemplate)
		s.run("step", "certificate", "create", "--template", "root.tpl", "--no-password", "--insecure", "--kty", "RSA", "--size", "2048", "--not-after", "87600h", "Root", "root.pem", "root.key")
		s.run("step", "certificate", "create", "--template", "issuing.tpl", "--ca", "root.pem", "--ca-key", "root.key", "--no-password", "--insecure", "--not-after", "43800h", "Issuing", "issuing.pem", "issuing.key")
		s.write("step/certs/root_ca.crt", s.read("root.pem"))
		s.write("step/certs/intermediate_ca.crt", s.read("issuing.pem"))
		s.write("step/secrets/intermediate_ca_key", s.read("issuing.key"))
		s.write("step/config/defaults.json", fmt.Sprintf(`{"ca-url": "https://127.0.0.1:18443", "fingerprint": %q, "root": %q}`,
			strings.TrimSpace(s.run("step", "certificate", "fingerprint", "root.pem")), s.path("step/certs/root_ca.crt")))
		s.run("step", "ca", "provisioner", "add", "nodes", "--type", "JWK", "--create", "--password-file", "pw", "--x509-template", "node.tpl",
			"--x509-max-dur", "8784h", "--x509-default-dur", "8760h", "--ca-config", "step/config/ca.json")
		server := s.command("step-ca", "step/config/ca.json", "--password-file", "pw")
		var log bytes.Buffer
		server.Stdout, server.Stderr = &log, &log
		if err := server.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
		eventually(t, "step-ca answers", func() bool { _, _, err := s.try("step", "ca", "health"); return err == nil })
		token := strings.TrimSpace(s.run("step", "ca", "token", "alpha", "--provisioner", "nodes", "--password-file", "pw"))
		s.run("step", "ca", "sign", "-f", "--token", token, "node.csr", "online.pem")
		out := s.hush("ca", "check", "example", "alpha", "--root-cert", "root.pem", "--intermediate-cert", "online.pem")
		if !strings.Contains(out, "CN=Issuing") {
			t.Fatal(out)
		}
		s.serve("root.pem", "online.pem", "node.key").mustIssue()
	})
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("not within 20 s: %s", what)
}

type issuer struct {
	site
	cmd    *exec.Cmd
	client *workload.Client
	log    *lockedBuffer
}

func (s site) serve(root, chain, key string) *issuer {
	s.t.Helper()
	sock := s.path("w.sock")
	i := &issuer{s, s.command(hushBin, "workload", "serve", "--trust-domain", "example", "--node", "alpha", "--socket", sock,
		"--root-cert", root, "--intermediate-cert", chain, "--intermediate-key", key), workload.NewClient("example", sock), &lockedBuffer{}}
	i.cmd.Stderr = i.log
	if err := i.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = i.cmd.Process.Kill(); _ = i.cmd.Wait() })
	eventually(s.t, "the workload socket serves", func() bool { return strings.Contains(i.log.String(), "workload socket serving") })
	return i
}

func (i *issuer) issue() (*workload.X509SVID, error) {
	ctx := context.Background()
	b, err := i.client.Bundle(ctx)
	if err != nil {
		return nil, err
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	return i.client.X509(ctx, key, b)
}

func (i *issuer) mustIssue() *workload.X509SVID {
	i.t.Helper()
	got, err := i.issue()
	if err != nil {
		if strings.Contains(err.Error(), "pidfd") {
			i.t.Skipf("kernel without SO_PEERPIDFD: %v", err)
		}
		i.t.Fatalf("%v\n%s", err, i.log)
	}
	return got
}

func (i *issuer) reload(want string) {
	i.t.Helper()
	before := strings.Count(i.log.String(), want)
	if err := i.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		i.t.Fatal(err)
	}
	eventually(i.t, want, func() bool { return strings.Count(i.log.String(), want) > before })
}

func TestARootAndAnIntermediateAreRenewedWithoutAGap(t *testing.T) {
	s := newSite(t, "openssl")
	s.opensslCA("old", "", "rsa2048")
	s.opensslCA("next", "", "p384")
	for _, n := range []string{"first", "second", "third"} {
		s.request(n, "alpha", "p256")
	}
	s.opensslSign("first", "old")
	s.opensslSign("second", "old")
	s.opensslSign("third", "next")
	s.write("roots.pem", s.read("old.pem"))
	s.write("node.pem", s.read("first.pem"))
	s.write("node.key", s.read("first.key"))
	i := s.serve("roots.pem", "node.pem", "node.key")
	first := i.mustIssue()

	var stop atomic.Bool
	var issued, failed atomic.Int64
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				if _, err := i.issue(); err != nil {
					failed.Add(1)
					t.Error(err)
					return
				}
				issued.Add(1)
			}
		})
	}
	under := func(name string) {
		t.Helper()
		before := issued.Load()
		if got := i.mustIssue().Chain[1].Issuer.CommonName; got != name {
			t.Errorf("signed under %q, want %q", got, name)
		}
		eventually(t, "issuing goes on", func() bool { return issued.Load() > before+20 || failed.Load() > 0 })
	}

	s.write("node.key", s.read("second.key"))
	i.reload("reload refused")
	s.write("node.pem", s.read("second.pem"))
	i.reload(`"msg":"reloaded"`)
	under("old")

	s.write("node.pem", s.read("third.pem"))
	s.write("node.key", s.read("third.key"))
	i.reload("reload refused")
	under("old")
	s.write("node.pem", s.read("second.pem"))
	s.write("node.key", s.read("second.key"))

	s.write("roots.pem", s.read("old.pem", "next.pem"))
	i.reload(`"msg":"reloaded"`)
	under("old")
	s.write("node.pem", s.read("third.pem"))
	s.write("node.key", s.read("third.key"))
	i.reload(`"msg":"reloaded"`)
	under("next")
	s.write("roots.pem", s.read("next.pem"))
	i.reload(`"msg":"reloaded"`)
	under("next")
	stop.Store(true)
	wg.Wait()
	if first.Chain[1].Equal(i.mustIssue().Chain[1]) {
		t.Error("the intermediate is still the first")
	}
	seen, err := i.client.Bundle(context.Background())
	if err != nil || len(seen.X509Authorities) != 1 {
		t.Fatalf("%+v %v", seen, err)
	}

	_ = i.cmd.Process.Kill()
	_ = i.cmd.Wait()
	again := s.serve("roots.pem", "node.pem", "node.key")
	after, err := again.client.Bundle(context.Background())
	if err != nil || after.Sequence < seen.Sequence {
		t.Fatalf("a restart takes the bundle back from sequence %d: %+v %v", seen.Sequence, after, err)
	}
}

func TestAnExpiredIntermediateLeavesTheBundleAndHealsByReload(t *testing.T) {
	s := newSite(t, "openssl")
	s.opensslCA("root", "", "p256")
	s.request("node", "alpha", "ed25519")
	s.opensslSign("node", "root")
	s.run("openssl", "x509", "-req", "-in", "node.csr", "-CA", "root.pem", "-CAkey", "root.key", "-copy_extensions", "copy", "-out", "late.pem",
		"-not_before", "20200101000000Z", "-not_after", "20210101000000Z")
	s.write("chain.pem", s.read("late.pem"))
	i := s.serve("root.pem", "chain.pem", "node.key")
	if b, err := i.client.Bundle(context.Background()); err != nil || len(b.X509Authorities) != 1 {
		t.Fatalf("no bundle: %v", err)
	}
	if _, err := i.issue(); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("issued under an expired intermediate: %v", err)
	}
	s.write("chain.pem", s.read("node.pem"))
	i.reload(`"msg":"reloaded"`)
	i.mustIssue()
}
