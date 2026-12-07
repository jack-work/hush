//go:build linux

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

// A Secret Service of our own on a session bus of our own. The tests below
// point hush at it the way the 12-06 run pointed hush at the real one, and
// then read what was asked of it. Nothing here may touch the real bus: the
// daemon config has no service dirs, so nothing (gnome-keyring included) can
// be activated on it, and the fake is the only owner of org.freedesktop.secrets.

const (
	ssName       = "org.freedesktop.secrets"
	ssPath       = dbus.ObjectPath("/org/freedesktop/secrets")
	ssAlias      = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	ssSession    = dbus.ObjectPath("/org/freedesktop/secrets/session/s1")
	ssItemPrefix = "/org/freedesktop/secrets/collection/login/"
)

type ssSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type fakeItem struct {
	attrs map[string]string
	value []byte
}

type fakeSecretService struct {
	addr  string
	conn  *dbus.Conn
	mu    sync.Mutex
	items map[dbus.ObjectPath]*fakeItem
	next  int
	calls []string
}

func (f *fakeSecretService) note(call string) {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	f.mu.Unlock()
}

func (f *fakeSecretService) mark() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeSecretService) callsSince(mark int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls[mark:]...)
}

func (f *fakeSecretService) addItem(attrs map[string]string, value []byte) dbus.ObjectPath {
	f.next++
	path := dbus.ObjectPath(fmt.Sprintf("%s%d", ssItemPrefix, f.next))
	f.items[path] = &fakeItem{attrs: attrs, value: value}
	f.conn.Export(ssItem{f, path}, path, "org.freedesktop.Secret.Item")
	return path
}

func (f *fakeSecretService) seed(t *testing.T, service, account, value string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.addItem(map[string]string{"service": service, "username": account}, []byte(value))
}

// entry is the value stored for (service, account), read without the bus.
func (f *fakeSecretService) entry(service, account string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, it := range f.items {
		if it.attrs["service"] == service && it.attrs["username"] == account {
			return string(it.value), true
		}
	}
	return "", false
}

type ssService struct{ f *fakeSecretService }

func (s ssService) OpenSession(algorithm string, _ dbus.Variant) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	s.f.note("OpenSession")
	return dbus.MakeVariant(""), ssSession, nil
}

func (s ssService) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	s.f.note("Unlock")
	return objects, "/", nil
}

type ssCollection struct{ f *fakeSecretService }

func (c ssCollection) SearchItems(search map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	c.f.note("SearchItems " + search["service"])
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	var out []dbus.ObjectPath
	for path, it := range c.f.items {
		match := true
		for k, v := range search {
			if it.attrs[k] != v {
				match = false
			}
		}
		if match {
			out = append(out, path)
		}
	}
	return out, nil
}

func (c ssCollection) CreateItem(props map[string]dbus.Variant, secret ssSecret, replace bool) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	attrs, _ := props["org.freedesktop.Secret.Item.Attributes"].Value().(map[string]string)
	c.f.note("CreateItem " + attrs["service"])
	c.f.mu.Lock()
	defer c.f.mu.Unlock()
	if replace {
		for path, it := range c.f.items {
			if it.attrs["service"] == attrs["service"] && it.attrs["username"] == attrs["username"] {
				it.value = secret.Value
				return path, "/", nil
			}
		}
	}
	return c.f.addItem(attrs, secret.Value), "/", nil
}

type ssItem struct {
	f    *fakeSecretService
	path dbus.ObjectPath
}

func (i ssItem) GetSecret(session dbus.ObjectPath) (ssSecret, *dbus.Error) {
	i.f.note("GetSecret " + string(i.path))
	i.f.mu.Lock()
	defer i.f.mu.Unlock()
	it, ok := i.f.items[i.path]
	if !ok {
		return ssSecret{}, dbus.MakeFailedError(fmt.Errorf("no item %s", i.path))
	}
	return ssSecret{Session: session, Parameters: []byte{}, Value: it.value, ContentType: "text/plain"}, nil
}

func (i ssItem) Delete() (dbus.ObjectPath, *dbus.Error) {
	i.f.note("Delete " + string(i.path))
	i.f.mu.Lock()
	defer i.f.mu.Unlock()
	delete(i.f.items, i.path)
	return "/", nil
}

type ssSessionObj struct{ f *fakeSecretService }

func (s ssSessionObj) Close() *dbus.Error {
	s.f.note("Close")
	return nil
}

const privateBusConfig = `<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path=%s</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
`

// startFakeSecretService runs a private dbus-daemon and serves the fake
// Secret Service on it. Its address is the only session bus a test below
// hands to hush.
func startFakeSecretService(t *testing.T) *fakeSecretService {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon not installed; cannot run a private session bus")
	}
	dir, err := os.MkdirTemp("", "hush-ss-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "bus")
	conf := filepath.Join(dir, "bus.conf")
	if err := os.WriteFile(conf, []byte(fmt.Sprintf(privateBusConfig, sock)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(daemon, "--config-file="+conf, "--nofork", "--nopidfile", "--nosyslog")
	cmd.Env = hermeticEnv()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start private dbus-daemon: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

	addr := "unix:path=" + sock
	var conn *dbus.Conn
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			if conn, err = dbus.Connect(addr); err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("private bus never answered at %s: %s", sock, stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Cleanup(func() { conn.Close() })

	f := &fakeSecretService{addr: addr, conn: conn, items: map[dbus.ObjectPath]*fakeItem{}}
	for obj, at := range map[interface{}]struct {
		path  dbus.ObjectPath
		iface string
	}{
		ssService{f}:    {ssPath, "org.freedesktop.Secret.Service"},
		ssCollection{f}: {ssAlias, "org.freedesktop.Secret.Collection"},
		ssSessionObj{f}: {ssSession, "org.freedesktop.Secret.Session"},
	} {
		if err := conn.Export(obj, at.path, at.iface); err != nil {
			t.Fatal(err)
		}
	}
	reply, err := conn.RequestName(ssName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("own %s on the private bus: reply %v, err %v", ssName, reply, err)
	}
	return f
}

var (
	productionOnce sync.Once
	productionBin  string
	productionErr  error
)

// productionHush is hush built the way it ships: no hushtest tag, so its
// keyring is whatever Secret Service its session bus offers.
func productionHush(t *testing.T) string {
	t.Helper()
	productionOnce.Do(func() {
		productionBin = filepath.Join(filepath.Dir(hushBin), "hush-production")
		out, err := exec.Command("go", "build", "-buildvcs=false", "-o", productionBin, "..").CombinedOutput()
		if err != nil {
			productionErr = fmt.Errorf("build production hush: %v\n%s", err, out)
		}
	})
	if productionErr != nil {
		t.Fatal(productionErr)
	}
	return productionBin
}

const (
	seededAccount = "default"
	seededValue   = "synthetic-seeded-passphrase-7f3a"
)

func seededService(t *testing.T) string {
	return "hush-test-isolation-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
}

// onBus runs bin in the world's environment with the session bus and
// keyring service of the incident put back.
func (w *world) onBus(bin string, ss *fakeSecretService, service string, extra []string, args ...string) (string, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = append(append([]string(nil), w.env...),
		"DBUS_SESSION_BUS_ADDRESS="+ss.addr,
		"HUSH_KEYRING_SERVICE="+service,
		"HUSH_NO_AGENT_SCOPE=1",
	)
	cmd.Env = append(cmd.Env, extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func requireUntouched(t *testing.T, ss *fakeSecretService, service string) {
	t.Helper()
	v, ok := ss.entry(service, seededAccount)
	if !ok {
		t.Fatalf("the seeded entry %s/%s is gone", service, seededAccount)
	}
	if v != seededValue {
		t.Fatalf("the seeded entry %s/%s was overwritten", service, seededAccount)
	}
}

func requireNoCalls(t *testing.T, ss *fakeSecretService, mark int, what string) {
	t.Helper()
	if calls := ss.callsSince(mark); len(calls) > 0 {
		t.Fatalf("%s reached the Secret Service: %v", what, calls)
	}
}

// The fake is only worth its silence if shipped hush can find it. This is
// the control for every test below: the same bus, the same entry, found.
func TestProductionHushFindsTheSeededEntryOnThePrivateBus(t *testing.T) {
	ss := startFakeSecretService(t)
	svc := seededService(t)
	ss.seed(t, svc, seededAccount, seededValue)
	w := newWorld(t)

	out, err := w.onBus(productionHush(t), ss, svc, nil, "keyring", "get")
	if err != nil || !strings.Contains(out, "present") {
		t.Fatalf("production hush did not find the seeded entry (err %v):\n%s", err, out)
	}
	if strings.Contains(out, seededValue) {
		t.Fatal("keyring get printed the value")
	}
	requireUntouched(t, ss, svc)
}

// A hushtest build (what e2e runs) has no Secret Service, whatever bus it
// is handed.
func TestTheTestBuildNeverReachesTheSecretService(t *testing.T) {
	ss := startFakeSecretService(t)
	svc := seededService(t)
	ss.seed(t, svc, seededAccount, seededValue)
	w := newWorld(t)

	mark := ss.mark()
	out, err := w.onBus(hushBin, ss, svc, nil, "keyring", "get")
	if err == nil || !strings.Contains(out, "not set") {
		t.Fatalf("the test build found an entry it cannot have (err %v):\n%s", err, out)
	}
	if _, err := w.onBus(hushBin, ss, svc, nil, "keyring", "clear"); err != nil {
		t.Fatalf("keyring clear: %v", err)
	}
	requireNoCalls(t, ss, mark, "the test build")
	requireUntouched(t, ss, svc)
}

// The 12-06 incident, replayed on shipped hush: a config dir with no
// hush.toml and no identity, the owner's service, a live Secret Service,
// no terminal. It read the entry, failed to verify it against a file that
// was not there, and deleted it.
func TestShippedHushLeavesTheEntryAloneWithNoIdentity(t *testing.T) {
	ss := startFakeSecretService(t)
	svc := seededService(t)
	ss.seed(t, svc, seededAccount, seededValue)
	w := newWorld(t)
	empty := t.TempDir()

	mark := ss.mark()
	out, err := w.onBus(productionHush(t), ss, svc, []string{"HUSH_CONFIG_DIR=" + empty},
		"oauth", "get", "viewer", "--timeout", "3s")
	if err == nil {
		t.Fatalf("oauth get succeeded with no identity:\n%s", out)
	}
	requireUntouched(t, ss, svc)
	requireNoCalls(t, ss, mark, "an unlock with no identity")
}

// The other half: an identity that is there, an entry that does not unlock
// it, nobody to ask. The entry stays and the error says why.
func TestShippedHushKeepsAnEntryThatDoesNotUnlockTheIdentity(t *testing.T) {
	ss := startFakeSecretService(t)
	svc := seededService(t)
	ss.seed(t, svc, seededAccount, seededValue)
	w := newWorld(t)
	w.writeUnlockableIdentity(t, "the-identity-passphrase-is-not-the-seeded-one")
	if err := os.Remove(filepath.Join(w.base, "config", "hush", "hush.toml")); err != nil {
		t.Fatal(err)
	}

	out, err := w.onBus(productionHush(t), ss, svc, nil, "oauth", "get", "viewer", "--timeout", "10s")
	if err == nil {
		t.Fatalf("oauth get succeeded with a passphrase that does not unlock:\n%s", out)
	}
	requireUntouched(t, ss, svc)
	for _, c := range ss.callsSince(0) {
		if strings.HasPrefix(c, "Delete") || strings.HasPrefix(c, "CreateItem") {
			t.Fatalf("shipped hush wrote to the keyring: %v", ss.callsSince(0))
		}
	}
	if !strings.Contains(out, "left in place") {
		t.Fatalf("the error does not say the entry was kept:\n%s", out)
	}
}

// The test run itself is poisoned the way the 12-06 lane's was: its own
// HUSH_CONFIG_DIR with no hush.toml, the owner's service name, and a live
// Secret Service on its session bus. A world must not notice any of it.
func TestAPoisonedTestRunCannotReachTheSecretService(t *testing.T) {
	ss := startFakeSecretService(t)
	svc := seededService(t)
	ss.seed(t, svc, seededAccount, seededValue)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", ss.addr)
	t.Setenv("HUSH_KEYRING_SERVICE", svc)
	t.Setenv("HUSH_CONFIG_DIR", t.TempDir())

	mark := ss.mark()
	TestOAuthGetGivesUpWhenStartingTheAgentNeverFinishes(t)
	requireNoCalls(t, ss, mark, "a world under a poisoned test run")
	requireUntouched(t, ss, svc)
}

// The regression test as it was asked for: a whole `go test ./...` run,
// poisoned like the 12-06 lane's, against a seeded entry on a private bus.
// It runs the suite again, so it is opt-in: HUSH_KEYRING_SWEEP=1.
// HUSH_KEYRING_SWEEP_TREE runs another checkout's suite instead (to show
// what an older tree does to the entry).
func TestAGoTestSweepLeavesASeededEntryAlone(t *testing.T) {
	if os.Getenv("HUSH_KEYRING_SWEEP") != "1" {
		t.Skip("set HUSH_KEYRING_SWEEP=1 to run the whole suite against a seeded private keyring")
	}
	tree := os.Getenv("HUSH_KEYRING_SWEEP_TREE")
	if tree == "" {
		tree = ".."
	}
	ss := startFakeSecretService(t)
	const svc = "hush-test-isolation-sweep"
	ss.seed(t, svc, seededAccount, seededValue)

	goEnv := func(k string) string {
		out, err := exec.Command("go", "env", k).Output()
		if err != nil {
			t.Fatalf("go env %s: %v", k, err)
		}
		return strings.TrimSpace(string(out))
	}
	scratch, err := os.MkdirTemp("", "hush-sweep-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(scratch) })
	dir := func(name string) string {
		p := filepath.Join(scratch, name)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cmd := exec.Command("go", "test", "-count=1", "-timeout", "20m", "./...")
	cmd.Dir = tree
	cmd.Env = hermeticEnv(
		"HOME="+dir("home"),
		"XDG_CONFIG_HOME="+dir("home/.config"),
		"XDG_STATE_HOME="+dir("home/.local/state"),
		"XDG_RUNTIME_DIR="+dir("run"),
		"HUSH_CONFIG_DIR="+dir("home/.config/hush"),
		"HUSH_STATE_DIR="+dir("state"),
		"HUSH_RUNTIME_DIR="+dir("hush-run"),
		"HUSH_KEYRING_SERVICE="+svc,
		"GOCACHE="+goEnv("GOCACHE"),
		"GOMODCACHE="+goEnv("GOMODCACHE"),
		"GOPATH="+goEnv("GOPATH"),
		"GOTOOLCHAIN=local",
		"GOPROXY=off",
	)
	cmd.Env = append(cmd.Env, "DBUS_SESSION_BUS_ADDRESS="+ss.addr)
	out, runErr := cmd.CombinedOutput()
	log := filepath.Join(os.TempDir(), "hush-keyring-sweep.log")
	_ = os.WriteFile(log, out, 0o600)

	calls := ss.callsSince(0)
	t.Logf("suite in %s: %v; %d Secret Service calls; full log %s", tree, runErr, len(calls), log)
	for _, c := range calls {
		t.Logf("  %s", c)
	}
	requireUntouched(t, ss, svc)
	if len(calls) > 0 {
		t.Fatalf("the suite made %d Secret Service calls", len(calls))
	}
	if !bytes.Contains(out, []byte("ok  ")) {
		t.Fatalf("the nested suite printed no package results:\n%s", out)
	}
}
