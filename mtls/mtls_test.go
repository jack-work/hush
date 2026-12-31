package mtls

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/ca"
	"github.com/jack-work/hush/spiffeid"
	"github.com/jack-work/hush/workload"
)

const td = "example"

type troupe struct {
	key  ed25519.PrivateKey
	cert *x509.Certificate
}

func newTroupe(t *testing.T) troupe {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	cert, err := ca.RootCert(td, key)
	if err != nil {
		t.Fatal(err)
	}
	return troupe{key, cert}
}

func (tr troupe) intermediate(t *testing.T, node string) (ed25519.PrivateKey, *x509.Certificate) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c, err := ca.IssueIntermediate(tr.key, tr.cert, td, node, key.Public(), time.Now(), ca.IntermediateTTL)
	if err != nil {
		t.Fatal(err)
	}
	return key, c
}

type machine struct {
	t      *testing.T
	auth   workload.Authority
	node   string
	unit   string
	socket string
	stop   func()
}

func (tr troupe) machine(t *testing.T, node, unit string) *machine {
	t.Helper()
	key, cert := tr.intermediate(t, node)
	dir, err := os.MkdirTemp("", "m")
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{t: t, node: node, unit: unit, socket: filepath.Join(dir, "w"), auth: workload.Authority{
		Intermediate: key, IntermediateCert: cert,
		Bundle: &bundle.Bundle{TrustDomain: td, Sequence: 1, X509Authorities: []*x509.Certificate{tr.cert}, JWTAuthorities: map[string]crypto.PublicKey{}},
	}}
	m.start()
	t.Cleanup(func() { m.stop(); os.RemoveAll(dir) })
	return m
}

func (m *machine) start() {
	l, err := net.Listen("unix", m.socket)
	if err != nil {
		m.t.Fatal(err)
	}
	srv := workload.NewServer(func(net.Conn) (workload.Peer, error) {
		return workload.Peer{PID: 1, Cgroup: "/system.slice/" + m.unit}, nil
	}, workload.NodePolicy(td, m.node), m.auth)
	srv.Log = slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, l); close(done) }()
	m.stop = func() { cancel(); <-done }
}

func (m *machine) id() spiffeid.ID {
	id, err := spiffeid.New(td, "node", m.node, "unit", m.unit)
	if err != nil {
		m.t.Fatal(err)
	}
	return id
}

func (m *machine) source() *Source {
	s := NewSource(workload.NewClient(td, m.socket))
	s.Log = slog.New(slog.DiscardHandler)
	return s
}

func run(t *testing.T, r *Relay, l net.Listener) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = r.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func echo(t *testing.T) (dial func(context.Context) (net.Conn, error), reached func() int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	n := make(chan struct{}, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n <- struct{}{}
			go func() {
				_, _ = io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", l.Addr().String())
	}, func() int { return len(n) }
}

func listener(t *testing.T) net.Listener {
	t.Helper()
	l, err := Listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type way struct {
	alpha, beta *machine
	dialer      *Source
	acceptor    *Source
	remote      string
	local       string
	reached     func() int
}

func newWay(t *testing.T, tr troupe) *way {
	t.Helper()
	w := &way{alpha: tr.machine(t, "alpha", "gateway.service"), beta: tr.machine(t, "beta", "end.service")}
	w.dialer, w.acceptor = w.alpha.source(), w.beta.source()
	to, reached := echo(t)
	w.reached = reached
	far, near := listener(t), listener(t)
	w.remote, w.local = far.Addr().String(), near.Addr().String()
	run(t, w.acceptor.AcceptRelay(to, w.alpha.id()), far)
	run(t, w.dialer.DialRelay(w.remote, w.beta.id()), near)
	return w
}

func say(t *testing.T, c net.Conn, what string) error {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte(what)); err != nil {
		return err
	}
	got := make([]byte, len(what))
	if _, err := io.ReadFull(c, got); err != nil {
		return err
	}
	if string(got) != what {
		t.Fatalf("got %q, want %q", got, what)
	}
	return nil
}

func (w *way) open(t *testing.T) (net.Conn, error) {
	t.Helper()
	c, err := net.Dial("tcp", w.local)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c, say(t, c, "hello")
}

func TestBytesPassWholeInBothDirectionsAndAHalfCloseIsKept(t *testing.T) {
	w := newWay(t, newTroupe(t))
	c, err := w.open(t)
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 5<<20)
	_, _ = rand.Read(big)
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	go func() {
		_, _ = c.Write(big)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("%d bytes back, want %d: %v", len(got), len(big), err)
	}
}

func TestOnlyTheNamedPeerIsLetThrough(t *testing.T) {
	tr := newTroupe(t)
	w := newWay(t, tr)
	leaf := func(tr troupe, issuer string, id spiffeid.ID, now time.Time) *tls.Certificate {
		ik, ic := tr.intermediate(t, issuer)
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: ic.SerialNumber, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		tmpl.URIs = append(tmpl.URIs, id.URL())
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ic, key.Public(), ik)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der, ic.Raw}, PrivateKey: key}
	}
	other, _ := spiffeid.New(td, "node", "alpha", "unit", "other.service")
	node, _ := spiffeid.Node(td, "alpha")
	gamma, _ := spiffeid.New(td, "node", "gamma", "unit", "gateway.service")
	now := time.Now()
	for name, tc := range map[string]struct {
		cert *tls.Certificate
		want string
	}{
		"the named peer":                            {leaf(tr, "alpha", w.alpha.id(), now), ""},
		"no certificate":                            {nil, "certificate required"},
		"another unit of that node":                 {leaf(tr, "alpha", other, now), "bad certificate"},
		"the node itself":                           {leaf(tr, "alpha", node, now), "bad certificate"},
		"that unit's name on another node":          {leaf(tr, "gamma", gamma, now), "bad certificate"},
		"the right name from another node's issuer": {leaf(tr, "gamma", w.alpha.id(), now), "bad certificate"},
		"the right name, expired":                   {leaf(tr, "alpha", w.alpha.id(), now.Add(-2*time.Hour)), "bad certificate"},
		"the right name, not yet valid":             {leaf(tr, "alpha", w.alpha.id(), now.Add(2*time.Hour)), "bad certificate"},
		"the right name under another root":         {leaf(newTroupe(t), "alpha", w.alpha.id(), now), "bad certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			before := w.reached()
			cfg := &tls.Config{InsecureSkipVerify: true}
			if tc.cert != nil {
				cfg.Certificates = []tls.Certificate{*tc.cert}
			}
			c, err := tls.Dial("tcp", w.remote, cfg)
			if err == nil {
				defer c.Close()
				err = say(t, c, "hello")
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if w.reached() != before {
				t.Fatal("a refused peer reached what lies behind")
			}
		})
	}
}

func TestTLS12IsRefused(t *testing.T) {
	w := newWay(t, newTroupe(t))
	if _, err := tls.Dial("tcp", w.remote, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("TLS 1.2 was taken")
	}
}

func TestTheDialerSendsNothingToAnotherPeer(t *testing.T) {
	tr := newTroupe(t)
	w := newWay(t, tr)
	for name, impostor := range map[string]*machine{
		"another unit": tr.machine(t, "beta", "else.service"),
		"another node": tr.machine(t, "gamma", "end.service"),
		"another root": newTroupe(t).machine(t, "beta", "end.service"),
	} {
		t.Run(name, func(t *testing.T) {
			to, reached := echo(t)
			l := listener(t)
			run(t, impostor.source().AcceptRelay(to, w.alpha.id()), l)
			if c, err := w.dialer.Dial(context.Background(), l.Addr().String(), w.beta.id()); err == nil {
				c.Close()
				t.Fatal("the impostor was taken")
			}
			if reached() != 0 {
				t.Fatal("bytes went on")
			}
		})
	}
}

func TestARenewalLeavesAnOpenConnectionAlone(t *testing.T) {
	w := newWay(t, newTroupe(t))
	c, err := w.open(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Source{w.dialer, w.acceptor} {
		old := s.current.Load()
		if _, err := s.renew(context.Background(), old); err != nil {
			t.Fatal(err)
		}
		if s.current.Load().cert.Leaf.SerialNumber.Cmp(old.cert.Leaf.SerialNumber) == 0 {
			t.Fatal("not renewed")
		}
	}
	if err := say(t, c, "still here"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.open(t); err != nil {
		t.Fatal(err)
	}
}

func TestWithoutItsWorkloadServicePastTheLifetimeNewConnectionsFailAndOpenOnesLive(t *testing.T) {
	w := newWay(t, newTroupe(t))
	c, err := w.open(t)
	if err != nil {
		t.Fatal(err)
	}
	w.alpha.stop()
	if _, err := w.open(t); err != nil {
		t.Fatalf("the certificate in hand still holds: %v", err)
	}
	have := w.dialer.current.Load()
	aged := *have
	aged.expires = time.Now().Add(-time.Second)
	w.dialer.current.Store(&aged)
	if _, err := w.open(t); err == nil {
		t.Fatal("a new connection was made without a certificate")
	}
	if err := say(t, c, "still here"); err != nil {
		t.Fatal(err)
	}
	w.alpha.start()
	time.Sleep(retryAfter)
	if _, err := w.open(t); err != nil {
		t.Fatalf("the service is back: %v", err)
	}
}

func TestKeepRenewedRenewsWhatIsDue(t *testing.T) {
	m := newTroupe(t).machine(t, "alpha", "gateway.service")
	s := m.source()
	s.Now = func() time.Time { return time.Now().Add(45 * time.Minute) }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, err := s.valid(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go s.KeepRenewed(ctx)
	for range 50 {
		if s.current.Load() != first {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("not renewed")
}

func TestARootTakenOutOfTheBundleIsNoLongerTrusted(t *testing.T) {
	w := newWay(t, newTroupe(t))
	if _, err := w.open(t); err != nil {
		t.Fatal(err)
	}
	auth := w.beta.auth
	next := *auth.Bundle
	next.Sequence, next.X509Authorities = 2, []*x509.Certificate{newTroupe(t).cert}
	auth.Bundle = &next
	w.beta.stop()
	w.beta.auth = auth
	w.beta.start()
	held := w.acceptor.current.Load().cert
	w.acceptor.refresh(context.Background())
	if w.acceptor.current.Load().cert != held {
		t.Fatal("the certificate changed with the bundle")
	}
	if _, err := w.open(t); err == nil {
		t.Fatal("a peer of the root that went was taken")
	}
}

func TestAMachineUnderAnExistingCAAndOneUnderHushMeet(t *testing.T) {
	old := newTroupe(t)
	w := newWay(t, old)
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	midKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := func(name string, by *x509.Certificate, signer crypto.Signer, pub crypto.PublicKey) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		if by == nil {
			by = tmpl
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, by, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := authority("site root", nil, rootKey, rootKey.Public())
	mid := authority("site issuing", root, rootKey, midKey.Public())
	_, nodeKey, _ := ed25519.GenerateKey(rand.Reader)
	node, err := ca.IssueIntermediate(midKey, mid, td, "beta", nodeKey.Public(), time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	both := &bundle.Bundle{TrustDomain: td, Sequence: 2, X509Authorities: []*x509.Certificate{old.cert, root}, JWTAuthorities: map[string]crypto.PublicKey{}}
	for _, m := range []*machine{w.alpha, w.beta} {
		m.stop()
		m.auth.Bundle = both
	}
	w.beta.auth.Intermediate, w.beta.auth.IntermediateCert, w.beta.auth.Above = nodeKey, node, []*x509.Certificate{mid}
	w.alpha.start()
	w.beta.start()
	if _, err := w.open(t); err != nil {
		t.Fatal(err)
	}
	if got := len(w.acceptor.current.Load().cert.Certificate); got != 3 {
		t.Fatalf("%d certificates go over, want the leaf, the node and the CA above it", got)
	}
}

func TestTheRelayEndsWithItsContext(t *testing.T) {
	w := newWay(t, newTroupe(t))
	to, _ := echo(t)
	l := listener(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.beta.source().AcceptRelay(to, w.alpha.id()).Serve(ctx, l) }()
	c, err := w.dialer.Dial(ctx, l.Addr().String(), w.beta.id())
	if err != nil {
		t.Fatal(err)
	}
	if err := say(t, c, "hello"); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an open connection keeps the relay from ending")
	}
}
