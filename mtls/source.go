package mtls

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jack-work/hush/bundle"
	"github.com/jack-work/hush/spiffeid"
	"github.com/jack-work/hush/svid"
	"github.com/jack-work/hush/workload"
)

const (
	checkEvery    = 5 * time.Second
	retryAfter    = time.Second
	refreshBundle = 5 * time.Minute
)

var ErrOtherPeer = errors.New("mtls: the peer is somebody else")

type Source struct {
	Log *slog.Logger
	Now func() time.Time

	client  *workload.Client
	current atomic.Pointer[identity]

	renewing sync.Mutex
	failure  error
	failedAt time.Time
}

type identity struct {
	id         spiffeid.ID
	cert       *tls.Certificate
	bundle     *bundle.Bundle
	renewAfter time.Time
	expires    time.Time
	refreshAt  time.Time
}

func NewSource(c *workload.Client) *Source {
	return &Source{Log: slog.Default(), Now: time.Now, client: c}
}

func (s *Source) KeepRenewed(ctx context.Context) {
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		have := s.current.Load()
		switch now := s.Now(); {
		case have == nil || !now.Before(have.renewAfter):
			_, _ = s.renew(ctx, have)
		case !now.Before(have.refreshAt):
			s.refresh(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Source) valid(ctx context.Context) (*identity, error) {
	have := s.current.Load()
	if have != nil && s.Now().Before(have.expires) {
		return have, nil
	}
	return s.renew(ctx, have)
}

func (s *Source) renew(ctx context.Context, old *identity) (*identity, error) {
	s.renewing.Lock()
	defer s.renewing.Unlock()
	if now := s.current.Load(); now != nil && (old == nil || now.cert != old.cert) {
		return now, nil
	}
	if s.failure != nil && time.Since(s.failedAt) < retryAfter {
		return nil, s.failure
	}
	fresh, err := s.fetch(ctx)
	if err != nil {
		if s.failure == nil {
			s.Log.Error("no new certificate", "error", err.Error())
		}
		s.failure, s.failedAt = fmt.Errorf("mtls: no certificate of our own: %w", err), time.Now()
		return nil, s.failure
	}
	s.failure = nil
	s.current.Store(fresh)
	s.Log.Info("certificate", "spiffe_id", fresh.id.String(), "expires", fresh.expires, "renew_after", fresh.renewAfter)
	return fresh, nil
}

func (s *Source) refresh(ctx context.Context) {
	s.renewing.Lock()
	defer s.renewing.Unlock()
	fresh := *s.current.Load()
	b, err := s.client.Bundle(ctx)
	if err != nil {
		s.Log.Warn("no new trust bundle", "error", err.Error())
	} else {
		fresh.bundle = b
	}
	fresh.refreshAt = s.nextRefresh(fresh.bundle)
	s.current.Store(&fresh)
}

func (s *Source) nextRefresh(b *bundle.Bundle) time.Time {
	every := refreshBundle
	if b.RefreshHint > 0 {
		every = min(every, b.RefreshHint)
	}
	return s.Now().Add(every)
}

func (s *Source) fetch(ctx context.Context) (*identity, error) {
	b, err := s.client.Bundle(ctx)
	if err != nil {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	got, err := s.client.X509(ctx, key, b)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{PrivateKey: got.Key, Leaf: got.Chain[0]}
	for _, c := range got.Chain {
		cert.Certificate = append(cert.Certificate, c.Raw)
	}
	return &identity{id: got.ID, cert: cert, bundle: b, renewAfter: got.RenewAfter, expires: got.Chain[0].NotAfter, refreshAt: s.nextRefresh(b)}, nil
}

func (s *Source) certificate(ctx context.Context) (*tls.Certificate, error) {
	have, err := s.valid(ctx)
	if err != nil {
		return nil, err
	}
	return have.cert, nil
}

func (s *Source) ServerConfig(peers ...spiffeid.ID) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.certificate(h.Context())
		},
		VerifyConnection: s.only(peers),
	}
}

func (s *Source) ClientConfig(peer spiffeid.ID) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		GetClientCertificate: func(r *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return s.certificate(r.Context())
		},
		VerifyConnection: s.only([]spiffeid.ID{peer}),
	}
}

func (s *Source) only(peers []spiffeid.ID) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		defer cancel()
		have, err := s.valid(ctx)
		if err != nil {
			return err
		}
		got, err := svid.VerifyX509(cs.PeerCertificates, have.bundle, s.Now())
		if err != nil {
			return err
		}
		if !slices.Contains(peers, got) {
			return fmt.Errorf("%w: %s", ErrOtherPeer, got)
		}
		return nil
	}
}
