package mtls

import (
	"context"
	"crypto/tls"
	"net"
	"time"

	"github.com/jack-work/hush/spiffeid"
)

const (
	handshakeTimeout = 10 * time.Second
	silenceTimeout   = 60 * time.Second
)

var keepAlive = net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3}

func Listen(ctx context.Context, address string) (net.Listener, error) {
	lc := net.ListenConfig{KeepAliveConfig: keepAlive, Control: endSilentPeers}
	return lc.Listen(ctx, "tcp", address)
}

func (s *Source) Dial(ctx context.Context, address string, peer spiffeid.ID) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	d := tls.Dialer{
		NetDialer: &net.Dialer{KeepAliveConfig: keepAlive, Control: endSilentPeers},
		Config:    s.ClientConfig(peer),
	}
	c, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}
