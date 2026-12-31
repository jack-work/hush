package mtls

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/jack-work/hush/spiffeid"
)

type Relay struct {
	Log  *slog.Logger
	Dial func(ctx context.Context) (net.Conn, error)
	TLS  *tls.Config
}

func (s *Source) AcceptRelay(to func(ctx context.Context) (net.Conn, error), peers ...spiffeid.ID) *Relay {
	return &Relay{Log: s.Log, Dial: to, TLS: s.ServerConfig(peers...)}
}

func (s *Source) DialRelay(address string, peer spiffeid.ID) *Relay {
	return &Relay{Log: s.Log, Dial: func(ctx context.Context) (net.Conn, error) { return s.Dial(ctx, address, peer) }}
}

func (r *Relay) Serve(ctx context.Context, l net.Listener) error {
	stop := context.AfterFunc(ctx, func() { l.Close() })
	defer stop()
	var open sync.WaitGroup
	defer open.Wait()
	for {
		c, err := l.Accept()
		if ctx.Err() != nil {
			if err == nil {
				c.Close()
			}
			return nil
		}
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			r.Log.Error("accept", "error", err.Error())
			time.Sleep(100 * time.Millisecond)
			continue
		}
		open.Go(func() { r.carry(ctx, c) })
	}
}

func (r *Relay) carry(ctx context.Context, in net.Conn) {
	defer in.Close()
	from := in.RemoteAddr().String()
	if r.TLS != nil {
		sec := tls.Server(in, r.TLS)
		hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		err := sec.HandshakeContext(hctx)
		cancel()
		if err != nil {
			r.Log.Warn("refused", "from", from, "error", err.Error())
			return
		}
		in = sec
	}
	dctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	out, err := r.Dial(dctx)
	cancel()
	if err != nil {
		r.Log.Warn("no way on", "from", from, "error", err.Error())
		return
	}
	defer out.Close()
	stop := context.AfterFunc(ctx, func() { in.Close(); out.Close() })
	defer stop()
	if err := join(in, out); err != nil && ctx.Err() == nil {
		r.Log.Info("connection broke", "from", from, "error", err.Error())
	}
}

func join(a, b net.Conn) error {
	ends := make(chan error, 2)
	pass := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			err = dst.(interface{ CloseWrite() error }).CloseWrite()
		}
		if err != nil {
			a.Close()
			b.Close()
		}
		ends <- err
	}
	go pass(a, b)
	go pass(b, a)
	first, second := <-ends, <-ends
	if first == nil || second != nil && errors.Is(first, net.ErrClosed) {
		return second
	}
	return first
}
