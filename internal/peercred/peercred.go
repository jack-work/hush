package peercred

import (
	"errors"
	"fmt"
	"net"
	"os"
)

var ErrUnsupported = errors.New("peer credentials are not available on this platform")

var ErrForeign = errors.New("the agent is not run by this user")

var ErrUnknown = errors.New("cannot tell who runs the agent")

var OwnUID = os.Getuid

func CheckOwn(conn net.Conn, path string) error {
	uid, err := peerUID(conn)
	if errors.Is(err, ErrUnsupported) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w at %s: %v", ErrUnknown, path, err)
	}
	if want := OwnUID(); uid != want {
		return fmt.Errorf("%w: the agent at %s is run by uid %d, not %d: refusing to talk to it", ErrForeign, path, uid, want)
	}
	return nil
}
