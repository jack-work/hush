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
	path := peercredtest.StartListenerAsAnotherUser(t, "TestForeignListenerHelperProcess")
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil {
		t.Fatalf("the peer uid could not be read: %v", err)
	}
	if uid == os.Getuid() {
		t.Skip("the helper did not end up as another user on this system")
	}
	err = CheckOwn(conn, path)
	if err == nil || !strings.Contains(err.Error(), "uid "+strconv.Itoa(uid)) {
		t.Fatalf("a listener really run by uid %d was accepted: %v", uid, err)
	}
}
