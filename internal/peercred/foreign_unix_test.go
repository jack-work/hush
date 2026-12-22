//go:build linux

package peercred

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/jack-work/hush/internal/peercred/peercredtest"
)

func TestForeignListenerHelperProcess(t *testing.T) { peercredtest.RunHelperIfAsked(t) }

func TestARealForeignListenerIsRefusedByItsActualUID(t *testing.T) {
	path, want := peercredtest.StartListenerAsAnotherUser(t, "TestForeignListenerHelperProcess")
	if want == os.Getuid() {
		t.Fatalf("the helper is uid %d, the same as ours, although it was started in a user namespace", want)
	}
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil {
		t.Fatalf("the peer uid could not be read: %v", err)
	}
	if uid != want {
		t.Fatalf("the peer of a listener run by uid %d was read as uid %d", want, uid)
	}
	err = CheckOwn(conn, path)
	if err == nil || !strings.Contains(err.Error(), "uid "+strconv.Itoa(want)) {
		t.Fatalf("a listener really run by uid %d was accepted: %v", want, err)
	}
}
