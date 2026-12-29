package oauth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type successorRow struct {
	Name      string   `json:"name"`
	Steps     []string `json:"steps"`
	Presented []string `json:"presented"`
	Writes    []int    `json:"writes"`
}

type rotatingServer struct {
	seen    []string
	refuses bool
}

func (s *rotatingServer) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	form, _ := url.ParseQuery(string(body))
	sent := form.Get("refresh_token")
	s.seen = append(s.seen, sent)
	if s.refuses {
		return fakeDoer{status: 400, body: `{"error":"invalid_grant"}`}.Do(r)
	}
	n, _ := strconv.Atoi(strings.TrimPrefix(sent, "R"))
	return fakeDoer{status: 200, body: fmt.Sprintf(`{"access_token":"A%d","refresh_token":"R%d","expires_in":3600}`, n+1, n+1)}.Do(r)
}

func pairOf(n string) Tokens {
	return Tokens{AccessToken: "A" + n, RefreshToken: "R" + n, ExpiresIn: 3600}
}

// A provider may revoke the whole grant when a replaced refresh token comes
// back, so once R2 is received R1 is never sent, whatever the disk does.
func TestARefreshedTokenOutlivesAFailedWrite(t *testing.T) {
	for _, row := range loadRows[successorRow](t, "testdata/unsaved_successor.json") {
		t.Run(row.Name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { row.run(t) })
		})
	}
}

func (row successorRow) run(t *testing.T) {
	dir, key := t.TempDir(), newTestKey(t)
	m := newTestManager(t, dir, key)
	var logs bytes.Buffer
	m.logger = log.New(&logs, "", 0)
	m.jitter = func(d time.Duration) time.Duration { return d }
	if err := m.Register(testCfg, pairOf("1")); err != nil {
		t.Fatal(err)
	}
	server := &rotatingServer{}
	m.httpClient = &http.Client{Transport: server}
	start := time.Now()
	var writes []int
	var renameFails, syncFails atomic.Bool
	full := errors.New("no space left on device")
	m.syncFile = func(*os.File) error {
		writes = append(writes, int(time.Since(start)/time.Second))
		return nil
	}
	m.renameFile = func(from, to string) error {
		if renameFails.Load() {
			return full
		}
		return os.Rename(from, to)
	}
	m.syncDirectory = func(*os.File) error {
		if syncFails.Load() {
			return full
		}
		return nil
	}
	name := testCfg.Name
	for _, step := range row.Steps {
		verb, arg, _ := strings.Cut(step, " ")
		var err error
		switch {
		case step == "disk fails":
			renameFails.Store(true)
		case step == "disk works":
			renameFails.Store(false)
		case step == "sync fails":
			syncFails.Store(true)
		case step == "server refuses":
			server.refuses = true
		case step == "refresh fails":
			if got, err := m.Refresh(name); err == nil {
				t.Fatalf("%s: got %q", step, got)
			}
		case step == "adopt":
			err = m.Adopt(name)
		case step == "delete":
			err = m.Delete(name)
		case step == "no file":
			if _, statErr := os.Stat(m.filePath(name)); !os.IsNotExist(statErr) {
				t.Fatalf("%s: the file is there: %v", step, statErr)
			}
		case strings.HasPrefix(step, "file becomes R"):
			other := newTestManager(t, dir, key)
			err = other.Register(testCfg, pairOf(strings.TrimPrefix(step, "file becomes R")))
		case verb == "refresh" || verb == "get":
			ask := map[string]func(string) (string, error){"refresh": m.Refresh, "get": m.Get}[verb]
			var got string
			if got, err = ask(name); err == nil && got != arg {
				t.Fatalf("%s: got %q", step, got)
			}
		case verb == "register":
			err = m.Register(testCfg, pairOf(strings.TrimPrefix(arg, "R")))
		case verb == "file":
			var disk plaintextTokens
			if _, disk, _, err = m.loadFile(m.filePath(name)); err == nil && disk.refresh != arg {
				t.Fatalf("%s: the file holds %q", step, disk.refresh)
			}
		case verb == "wait":
			seconds, bad := strconv.Atoi(arg)
			err = bad
			time.Sleep(time.Duration(seconds) * time.Second)
			synctest.Wait()
		case verb == "stop":
			if got := m.Stop(); got != map[string]error{"clean": nil, "uncertain": ErrDrainUncertain}[arg] {
				t.Fatalf("%s: got %v", step, got)
			}
		default:
			t.Fatalf("unknown step %q", step)
		}
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
	}
	if !slices.Equal(server.seen, row.Presented) {
		t.Fatalf("presented %v, want %v", server.seen, row.Presented)
	}
	if !slices.Equal(writes, row.Writes) {
		t.Fatalf("wrote at %v, want %v", writes, row.Writes)
	}
	if !strings.Contains(logs.String(), "only in memory") {
		t.Fatalf("nothing says that the tokens are only in memory:\n%s", logs.String())
	}
}
