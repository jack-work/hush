//go:build !linux && !darwin

package peercred

import "net"

func peerUID(net.Conn) (int, error) { return 0, ErrUnsupported }
