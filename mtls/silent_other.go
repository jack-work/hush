//go:build !linux

package mtls

import "syscall"

func endSilentPeers(_, _ string, _ syscall.RawConn) error { return nil }
