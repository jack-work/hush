package e2e

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 12-06: a world built on os.Environ() took the outer HUSH_CONFIG_DIR, so
// the hush.toml the test wrote was never read, and took the real session
// bus with it. Nothing the test run exports may reach a world's commands.
func TestAWorldIgnoresTheEnvironmentOfTheTestRun(t *testing.T) {
	poisoned := t.TempDir()
	for _, k := range []string{
		"HUSH_CONFIG_DIR", "HUSH_STATE_DIR", "HUSH_RUNTIME_DIR", "HUSH_IDENTITY",
		"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "HOME",
	} {
		t.Setenv(k, filepath.Join(poisoned, strings.ToLower(k)))
	}
	t.Setenv("HUSH_KEYRING_SERVICE", "poisoned-service")
	t.Setenv("HUSH_TTL", "17m")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(poisoned, "bus"))

	w := newWorld(t)
	for _, kv := range w.command("status").Env {
		if strings.Contains(kv, poisoned) || strings.Contains(kv, "poisoned-service") || kv == "HUSH_TTL=17m" {
			t.Errorf("the world inherited %s", kv)
		}
	}

	out, _ := w.command("status").CombinedOutput()
	s := string(out)
	if strings.Contains(s, poisoned) || strings.Contains(s, "poisoned-service") || strings.Contains(s, "17m") {
		t.Fatalf("hush in the world resolved the outer environment:\n%s", s)
	}
	if !strings.Contains(s, filepath.Join(w.base, "config", "hush")) {
		t.Fatalf("hush in the world did not resolve the world's config dir:\n%s", s)
	}
}

func TestAWorldHasNoSessionBus(t *testing.T) {
	w := newWorld(t)
	var bus []string
	for _, kv := range w.command("status").Env {
		if strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS=") {
			bus = append(bus, kv)
		}
	}
	if len(bus) != 1 || bus[0] != "DBUS_SESSION_BUS_ADDRESS="+noBus {
		t.Fatalf("world session bus = %v, want only %s", bus, noBus)
	}
	if _, err := os.Stat(strings.TrimPrefix(noBus, "unix:path=")); !os.IsNotExist(err) {
		t.Fatalf("%s exists (stat err %v); a world could reach whatever listens there", noBus, err)
	}
}
