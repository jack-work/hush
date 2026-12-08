package peercred

import (
	"errors"
	"fmt"
	"net"
	"os"
)

var ErrUnsupported = errors.New("peer credentials are not available on this platform")

var OwnUID = os.Getuid

func CheckOwn(conn net.Conn, path string) error {
	uid, err := peerUID(conn)
	if errors.Is(err, ErrUnsupported) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot tell who runs the agent at %s: %w", path, err)
	}
	if want := OwnUID(); uid != want {
		return fmt.Errorf("the agent at %s is run by uid %d, not %d: refusing to talk to it", path, uid, want)
	}
	return nil
}
